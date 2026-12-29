// Vendamigo — backend Pix Efí em Node puro para Render (DESLIGADO por padrão).
// Sem dependências. Segredos só por variáveis de ambiente / Secret Files do Render:
// EFI_CLIENT_ID, EFI_CLIENT_SECRET, EFI_PIX_KEY, WEBHOOK_SECRET, ADMIN_TOKEN,
// FIREBASE_SERVICE_ACCOUNT_JSON e arquivos /etc/secrets/cert.pem + /etc/secrets/key.pem.
// Conta PJ separada: EFI_PJ_CLIENT_ID, EFI_PJ_CLIENT_SECRET, EFI_PJ_PIX_KEY e
// Secret Files cert-pj.pem/key-pj.pem. EFI_ACTIVE_ACCOUNT=pf (padrão) ou pj
// escolhe uma conta inteira; valor inválido volta para pf, nunca mistura.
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

// Seleção única da conta Efí. Todos os caminhos Pix (certificado, token,
// cobrança/consulta, webhook e repasse) leem daqui, para PF e PJ nunca se
// misturarem. Sem EFI_ACTIVE_ACCOUNT, ou com valor diferente de pf/pj, vale
// pf: a conta que já recebia continua recebendo até decisão explícita.
export function efiAccountConfig(env = process.env) {
  const requested = String(env.EFI_ACTIVE_ACCOUNT || 'pf').trim().toLowerCase();
  const activeAccount = requested === 'pj' ? 'pj' : 'pf';
  const accounts = {
    pf: {
      account: 'pf',
      clientId: String(env.EFI_CLIENT_ID || '').trim(),
      clientSecret: String(env.EFI_CLIENT_SECRET || '').trim(),
      pixKey: String(env.EFI_PIX_KEY || '').trim(),
      certPath: env.EFI_CERT_PATH || '/etc/secrets/cert.pem',
      keyPath: env.EFI_KEY_PATH || '/etc/secrets/key.pem',
    },
    pj: {
      account: 'pj',
      clientId: String(env.EFI_PJ_CLIENT_ID || '').trim(),
      clientSecret: String(env.EFI_PJ_CLIENT_SECRET || '').trim(),
      pixKey: String(env.EFI_PJ_PIX_KEY || '').trim(),
      certPath: env.EFI_PJ_CERT_PATH || '/etc/secrets/cert-pj.pem',
      keyPath: env.EFI_PJ_KEY_PATH || '/etc/secrets/key-pj.pem',
    },
  };
  return {
    activeAccount,
    activeAccountValid: requested === 'pf' || requested === 'pj',
    active: accounts[activeAccount],
    pf: accounts.pf,
    pj: accounts.pj,
  };
}
const pixKeyPresent = v => present(v) && !/\s/.test(String(v).trim());
function inspectEfiCertificate(account) {
  const out = { cert: false, key: false, match: false, validNow: false };
  let cert = null, key = null;
  try {
    cert = new crypto.X509Certificate(firstPemBlock(fs.readFileSync(account.certPath, 'utf8')));
    out.cert = true;
    const now = Date.now();
    out.validNow = Date.parse(cert.validFrom) <= now && now <= Date.parse(cert.validTo);
  } catch { /* segue falso */ }
  try {
    key = crypto.createPrivateKey(firstPemBlock(fs.readFileSync(account.keyPath, 'utf8')));
    out.key = true;
  } catch { /* segue falso */ }
  try { out.match = !!(cert && key && cert.checkPrivateKey(key)); } catch { out.match = false; }
  return out;
}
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
    ...init, signal: init.signal || AbortSignal.timeout(10000),
    headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json', ...(init.headers || {}) },
  });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error('firestore ' + res.status);
  return res.json();
}
const fsGet = async (env, coll, id) => docToObject(await fsFetch(env, `/${coll}/${encodeURIComponent(id)}`));
// Leitura com updateTime: é a trava otimista da fila de repasses (claim
// transacional por precondição — duas execuções não reivindicam o mesmo doc).
async function fsGetRaw(env, coll, id) {
  const doc = await fsFetch(env, `/${coll}/${encodeURIComponent(id)}`);
  if (!doc) return null;
  return { id, data: docToObject(doc), updateTime: doc.updateTime || '' };
}
async function fsQueryWhere(env, coll, field, op, value, limit = 200) {
  const out = await fsFetch(env, ':runQuery', {
    method: 'POST',
    body: JSON.stringify({ structuredQuery: { from: [{ collectionId: coll }], where: { fieldFilter: { field: { fieldPath: field }, op, value: toFsValue(value) } }, limit } }),
  });
  return (out || []).filter(r => r.document).map(r => ({ id: r.document.name.split('/').pop(), ...docToObject(r.document), _updateTime: r.document.updateTime || '' }));
}
const fsQueryEquals = (env, coll, field, value) => fsQueryWhere(env, coll, field, 'EQUAL', value, 20);
async function fsCommit(env, writes) {
  const project = env.FIREBASE_PROJECT_ID || 'agua-e-gas-pedidos';
  const prefix = `projects/${project}/databases/(default)/documents`;
  await fsFetch(env, ':commit', {
    method: 'POST',
    body: JSON.stringify({
      writes: writes.map(w => ({
        update: { name: `${prefix}/${w.coll}/${w.id}`, fields: Object.fromEntries(Object.entries(w.fields).map(([k, v]) => [k, toFsValue(v)])) },
        updateMask: { fieldPaths: Object.keys(w.fields) },
        currentDocument: w.createOnly ? { exists: false }
          : w.updateTime ? { updateTime: w.updateTime } : { exists: true },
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
const diagEfiTokenCache = new Map();

// Chat "Tio Mura responde": IA de verdade só por aqui, com chave fora do
// aplicativo. Desligado por padrão; ligar exige provedor/chave no painel,
// custo aprovado pelo dono e a base aprovada como limite das respostas.
export function aiChatEnabled(env) {
  return env.AI_CHAT_ENABLED === 'true' && present(env.AI_PROVIDER_API_KEY);
}
const chatUsage = new Map();
export function handleChatAsk(env, input, ip = '', now = new Date()) {
  const question = String(input?.question || '').trim().slice(0, 300);
  if (!question) return { status: 400, body: { error: 'pergunta vazia' } };
  if (/\d{11,}/.test(question.replace(/\D/g, '')) || /[\w.+-]+@[\w-]+\.[\w.]+/.test(question))
    return { status: 400, body: { error: 'nao envie documento, cartao ou e-mail no chat' } };
  const day = now.toISOString().slice(0, 10);
  const key = day + ':' + (ip || 'sem-ip');
  const limit = Math.max(1, Number(env.AI_CHAT_DAILY_LIMIT || 30) || 30);
  const used = chatUsage.get(key) || 0;
  if (used >= limit) return { status: 429, body: { error: 'limite diario do chat', fallback: true } };
  chatUsage.set(key, used + 1);
  if (!aiChatEnabled(env))
    return { status: 200, body: { enabled: false, fallback: true, answer: null } };
  // Provedor ainda não contratado: mesmo ligado sem integração, cai para a
  // base aprovada do aplicativo em vez de inventar resposta.
  return { status: 200, body: { enabled: false, fallback: true, answer: null } };
}

export async function configDiagnostics(env = process.env, deps = {}) {
  const accounts = efiAccountConfig(env);
  const active = accounts.active;
  const activeCert = inspectEfiCertificate(active);
  const pjCert = inspectEfiCertificate(accounts.pj);
  const out = {
    efiActiveAccount: accounts.activeAccount,
    efiActiveAccountValid: accounts.activeAccountValid,
    efiClientId: present(active.clientId),
    efiClientSecret: present(active.clientSecret),
    efiPixKey: pixKeyPresent(active.pixKey),
    efiPjClientId: present(accounts.pj.clientId),
    efiPjClientSecret: present(accounts.pj.clientSecret),
    efiPjPixKey: pixKeyPresent(accounts.pj.pixKey),
    efiPjCert: pjCert.cert,
    efiPjKey: pjCert.key,
    efiPjCertKeyMatch: pjCert.match,
    efiPjCertValidNow: pjCert.validNow,
    efiPjConfigured: present(accounts.pj.clientId) && present(accounts.pj.clientSecret) &&
      pixKeyPresent(accounts.pj.pixKey) && pjCert.cert && pjCert.key && pjCert.match && pjCert.validNow,
    webhookSecret: present(env.WEBHOOK_SECRET),
    adminToken: present(env.ADMIN_TOKEN),
    publicBaseUrl: false,
    firebaseServiceAccount: false,
    firebaseToken: false,
    efiCert: activeCert.cert,
    efiKey: activeCert.key,
    efiCertKeyMatch: activeCert.match,
    efiCertValidNow: activeCert.validNow,
    efiToken: false,
    efiTokenStatus: 0,
    efiTokenErrorKind: 'not_checked',
    webhookRegistered: false,
    webhookErrorKind: 'not_checked',
    ...lastChargeDiagnostics(),
    autoStorePayoutEnabled: autoPayoutEnabled(env),
    autoPayoutDailyLimitConfigured: autoPayoutDailyLimitCents(env) > 0,
    autoPayoutCutoffConfigured: !!autoPayoutCutoff(env),
    autoPayoutPaused: await payoutPaused(env, deps).catch(() => false),
    aiChatEnabled: aiChatEnabled(env),
    ...lastPayoutDiagnostics(),
    cardPaymentsEnabled: cardEnabled(env),
    efiAccountId: present(env.EFI_ACCOUNT_ID),
    ...lastCardDiagnostics(),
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
  const diagCacheKey = [env.EFI_ENV || 'homologacao', active.account,
    crypto.createHash('sha256').update(active.clientId + '\n' + active.certPath + '\n' + active.keyPath).digest('hex')].join('|');
  const cachedDiag = diagEfiTokenCache.get(diagCacheKey);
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
    } else if (cachedDiag && cachedDiag.exp > Date.now()) {
      ({ efiToken: out.efiToken, efiTokenStatus: out.efiTokenStatus, efiTokenErrorKind: out.efiTokenErrorKind } = cachedDiag.value);
    } else {
      try {
        out.efiToken = !!(await efiToken(env, 8000));
        out.efiTokenStatus = out.efiToken ? 200 : 0;
        out.efiTokenErrorKind = out.efiToken ? 'none' : 'unknown';
      } catch (err) {
        out.efiToken = false;
        ({ status: out.efiTokenStatus, kind: out.efiTokenErrorKind } = classifyEfiTokenError(err));
      }
      diagEfiTokenCache.set(diagCacheKey, {
        value: { efiToken: out.efiToken, efiTokenStatus: out.efiTokenStatus, efiTokenErrorKind: out.efiTokenErrorKind },
        exp: Date.now() + (out.efiToken ? 5 * 60 * 1000 : 60 * 1000),
      });
    }
  }
  return out;
}

// ---------- Efí (mTLS de saída com https.Agent) ----------
const efiAgents = new Map();
export function loadEfiAgent(env = process.env) {
  const account = efiAccountConfig(env).active;
  const cacheKey = [account.account, account.certPath, account.keyPath].join('|');
  if (efiAgents.has(cacheKey)) return efiAgents.get(cacheKey);
  const cert = firstPemBlock(fs.readFileSync(account.certPath, 'utf8'));
  const key = firstPemBlock(fs.readFileSync(account.keyPath, 'utf8'));
  const agent = new https.Agent({ cert, key, keepAlive: true });
  efiAgents.set(cacheKey, agent);
  return agent;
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
    req.setTimeout(init.timeoutMs || 15000, () => {
      const err = new Error('efi timeout');
      err.code = 'ETIMEDOUT';
      req.destroy(err);
    });
    if (body) req.write(body);
    req.end();
  });
}
const efiTokenCache = new Map();
async function efiToken(env, timeoutMs) {
  const account = efiAccountConfig(env).active;
  const cacheKey = [env.EFI_ENV || 'homologacao', account.account,
    crypto.createHash('sha256').update(account.clientId).digest('hex')].join('|');
  const cached = efiTokenCache.get(cacheKey);
  if (cached?.token && cached.exp > Date.now() + 60000) return cached.token;
  const basic = Buffer.from(account.clientId + ':' + account.clientSecret).toString('base64');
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
  efiTokenCache.set(cacheKey, { token: res.data.access_token, exp: Date.now() + (res.data.expires_in || 3600) * 1000 });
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
    // Só o nome/código do erro da Efí, se for um identificador simples:
    // nunca a mensagem/corpo, que pode trazer dado da conta ou da chave.
    const nome = String(res.data?.nome || res.data?.error || '');
    if (/^[a-z][a-z0-9_]{2,60}$/.test(nome)) err.efiNome = nome;
    throw err;
  }
  return res.data;
}

// Diagnóstico seguro da última tentativa de cobrança: só código HTTP,
// categoria genérica, etapa e hora. Sem orderId, chave Pix, token, QR,
// copia-e-cola ou corpo/mensagem da Efí.
let lastChargeState = { lastChargeStatus: 0, lastChargeErrorKind: 'not_checked', lastChargeStage: '', lastChargeAt: null };
const EFI_CHARGE_ERROR_KINDS = {
  chave_invalida: 'invalid_pix_key',
  txid_duplicado: 'duplicate_txid',
  cobranca_nao_encontrada: 'charge_not_found',
  status_cobranca_invalido: 'invalid_charge_status',
  acesso_negado: 'forbidden',
  unauthorized: 'unauthorized',
  forbidden: 'forbidden',
};
export function classifyChargeError(err, stage = '') {
  const status = Number.isInteger(err?.status) ? err.status : 0;
  if (err?.chargeKind) return { status, kind: err.chargeKind };
  if (err?.efiNome && EFI_CHARGE_ERROR_KINDS[err.efiNome]) return { status, kind: EFI_CHARGE_ERROR_KINDS[err.efiNome] };
  if (/firestore|google auth|conta de servico/i.test(String(err?.message || ''))) return { status, kind: 'database' };
  const classified = classifyEfiTokenError(err);
  return { status: classified.status, kind: classified.kind === 'unknown' && stage ? 'unknown_' + stage : classified.kind };
}
function recordCharge(status, kind, stage) {
  lastChargeState = {
    lastChargeStatus: status, lastChargeErrorKind: kind,
    lastChargeStage: stage, lastChargeAt: new Date().toISOString(),
  };
}
export function lastChargeDiagnostics() { return { ...lastChargeState }; }


// Divisão Pix na hora (split Efí): só entre contas Efí. A loja cadastra
// CPF/CNPJ + número da conta Efí dela; chave Pix de outro banco não entra
// no split e recebe por repasse da plataforma. Repasse fixo = parte
// líquida da loja (companyShareCents, já com 90% da taxa do Pix descontada
// e entrega/cupom), divisaoTarifa assumir_total: a tarifa inteira sai da
// parte da plataforma, que reteve também os 90% da loja — sobra exatamente
// a comissão líquida (+ taxa do provedor configurada, se houver).
export function splitCalculation(order) {
  const total = Number(order?.totalCents || 0);
  const company = Number(order?.companyShareCents);
  const commission = Number(order?.commissionNetCents || 0);
  const fee = Number(order?.paymentFeeCents ?? order?.providerFeeCents ?? 0);
  const service = Number(order?.providerServiceFeeCents || 0);
  if (!Number.isInteger(total) || total <= 0 || !Number.isInteger(company) || company <= 0 || company >= total) return null;
  if (company + commission + fee + service !== total) return null;
  return { companyCents: company, platformCents: total - company, commissionNetCents: commission, feeCents: fee };
}
export function efiFavorecido(priv) {
  const doc = String(priv?.efiDocumento || '').replace(/\D/g, '');
  const conta = String(priv?.efiConta || '').replace(/\D/g, '');
  if (!/^\d{4,12}$/.test(conta)) return null;
  if (/^\d{11}$/.test(doc)) return { cpf: doc, conta };
  if (/^\d{14}$/.test(doc)) return { cnpj: doc, conta };
  return null;
}

// ---------- Regras de negócio (mesmas do cloudflare-worker) ----------
export async function createCharge(env, orderId, deps = {}) {
  const readOrder = deps.fsGet || ((coll, id) => fsGet(env, coll, id));
  const commit = deps.fsCommit || (writes => fsCommit(env, writes));
  const efi = deps.efiJson || ((path, init) => efiJson(env, path, init));
  let stage = 'read_order';
  try {
    const order = await readOrder('orders', orderId);
    stage = 'validate';
    if (!order) { recordCharge(404, 'order_not_found', stage); return { status: 404, body: { error: 'pedido nao encontrado', errorKind: 'order_not_found' } }; }
    if (order.paymentChannel !== 'aplicativo' || order.payment !== 'Pix pelo aplicativo (QR Code)') {
      recordCharge(409, 'not_app_pix', stage);
      return { status: 409, body: { error: 'pedido nao e Pix pelo aplicativo', errorKind: 'not_app_pix' } };
    }
    if (order.status === 'cancelado') { recordCharge(409, 'order_cancelled', stage); return { status: 409, body: { error: 'pedido cancelado', errorKind: 'order_cancelled' } }; }
    if (['pendente', 'respondido', 'recusado'].includes(order.quoteStatus)) { recordCharge(409, 'quote_not_accepted', stage); return { status: 409, body: { error: 'orçamento ainda não aceito pelo cliente', errorKind: 'quote_not_accepted' } }; }
    if (order.paymentStatus === 'pago') { recordCharge(200, 'none', 'done'); return { status: 200, body: { paymentStatus: 'pago' } }; }
    const cents = order.paymentAmountCents || order.totalCents;
    if (cents !== order.totalCents) { recordCharge(409, 'amount_mismatch', stage); return { status: 409, body: { error: 'valor divergente', errorKind: 'amount_mismatch' } }; }
    if (order.paymentCopyPaste && order.paymentStatus === 'aguardando-pagamento' &&
        order.paymentExpiresAt && new Date(order.paymentExpiresAt) > new Date()) {
      recordCharge(200, 'none', 'done');
      return { status: 200, body: { paymentStatus: 'aguardando-pagamento', copyPaste: order.paymentCopyPaste, paymentExpiresAt: order.paymentExpiresAt } };
    }

    // Mesmo pedido, mesmo txid: se uma tentativa anterior criou a cobrança
    // na Efí mas a resposta/QR/salvamento falhou, o PUT repetido responde
    // 409 txid_duplicado. Nesse caso reaproveita a cobrança existente em
    // vez de travar o cliente girando. Cobrança removida/expirada ganha
    // txid novo determinístico a partir do vencimento anterior.
    let txid = order.paymentChargeId || txidForOrder(orderId);
    const putCob = tx => efi('/v2/cob/' + tx, {
      method: 'PUT',
      body: JSON.stringify({
        calendario: { expiracao: 3600 },
        valor: { original: centsToAmount(cents) },
        chave: efiAccountConfig(env).active.pixKey,
        solicitacaoPagador: 'Pedido Vendamigo ' + orderId.slice(0, 6).toUpperCase(),
      }),
    });
    stage = 'create_cob';
    let cob;
    try {
      cob = await putCob(txid);
    } catch (err) {
      if (err?.status !== 409) throw err;
      cob = await efi('/v2/cob/' + encodeURIComponent(txid));
      if (String(cob.status || '').startsWith('REMOVIDA')) {
        txid = txidForOrder(orderId + ':retry:' + (order.paymentExpiresAt || cob.status));
        cob = await putCob(txid);
      }
    }
    if (cob.status === 'CONCLUIDA') {
      stage = 'save_order';
      const now = new Date();
      const fields = { paymentStatus: 'pago', paymentChargeId: txid, paymentUpdatedAt: now, updatedAt: now };
      await commit([{ coll: 'orders', id: orderId, fields }, { coll: 'orderTracking', id: orderId, fields }]);
      recordCharge(200, 'none', 'done');
      return { status: 200, body: { paymentStatus: 'pago' } };
    }
    const activePixKey = efiAccountConfig(env).active.pixKey;
    if (cob.chave && activePixKey && cob.chave !== activePixKey) {
      const err = new Error('chave divergente'); err.chargeKind = 'invalid_pix_key'; throw err;
    }
    if (cob.valor?.original && amountToCents(cob.valor.original) !== cents) {
      const err = new Error('valor divergente'); err.chargeKind = 'amount_mismatch'; throw err;
    }

    // Split na hora, se a loja tiver conta Efí cadastrada. Falha de split
    // (ex.: escopo gn.split.write ainda não liberado) não bloqueia a venda:
    // o pedido fica marcado para repasse e o QR sai do mesmo jeito.
    stage = 'split';
    let splitFields = {};
    if (order.splitConfigId && order.splitStatus === 'dividido-na-hora') {
      splitFields = { splitStatus: 'dividido-na-hora', splitConfigId: order.splitConfigId, splitCompanyCents: order.splitCompanyCents || 0 };
    } else {
      const priv = order.companyId ? await readOrder('companyPrivate', order.companyId).catch(() => null) : null;
      const favorecido = efiFavorecido(priv);
      const calc = splitCalculation(order);
      if (!priv?.storePixKey && !favorecido) splitFields = { splitStatus: 'falta-pix-loja' };
      else if (!favorecido || !calc) splitFields = { splitStatus: 'repasse-pix-loja' };
      else {
        try {
          const cfg = await efi('/v2/gn/split/config', {
            method: 'POST',
            body: JSON.stringify({
              descricao: 'Vendamigo pedido ' + orderId.slice(0, 6).toUpperCase(),
              lancamento: { imediato: true },
              split: {
                divisaoTarifa: 'assumir_total',
                minhaParte: { tipo: 'fixo', valor: centsToAmount(calc.platformCents) },
                repasses: [{ tipo: 'fixo', valor: centsToAmount(calc.companyCents), favorecido }],
              },
            }),
          });
          const splitConfigId = String(cfg.id || '');
          if (!splitConfigId) throw new Error('split sem id');
          await efi('/v2/gn/split/cob/' + encodeURIComponent(txid) + '/vinculo/' + encodeURIComponent(splitConfigId), { method: 'PUT' });
          splitFields = { splitStatus: 'dividido-na-hora', splitConfigId, splitCompanyCents: calc.companyCents, splitPlatformCents: calc.platformCents };
        } catch (err) {
          const { kind } = classifyChargeError(err, stage);
          splitFields = { splitStatus: 'nao-dividido', splitErrorKind: kind };
          console.error('split', kind);
        }
      }
    }

    // A própria cobrança já traz pixCopiaECola; o endpoint de QR é só para
    // a imagem. Se ele falhar, o copia-e-cola ainda destrava o pagamento.
    stage = 'get_qr';
    let copyPaste = String(cob.pixCopiaECola || '').trim();
    let qrImage = '';
    if (cob.loc?.id) {
      try {
        const qr = await efi(`/v2/loc/${cob.loc.id}/qrcode`);
        copyPaste = String(qr.qrcode || copyPaste).trim();
        qrImage = qr.imagemQrcode || '';
      } catch (err) {
        if (!copyPaste) throw err;
      }
    }
    if (!copyPaste) {
      const err = new Error('sem copia e cola'); err.chargeKind = 'missing_copy_paste'; throw err;
    }

    stage = 'save_order';
    const expiresAt = new Date(Date.now() + 3600 * 1000);
    const fields = {
      paymentStatus: 'aguardando-pagamento', paymentChargeId: txid,
      paymentQrCode: qrImage, paymentCopyPaste: copyPaste,
      paymentExpiresAt: expiresAt, paymentUpdatedAt: new Date(), updatedAt: new Date(), ...splitFields,
    };
    await commit([
      { coll: 'orders', id: orderId, fields },
      { coll: 'orderTracking', id: orderId, fields },
    ]);
    recordCharge(200, 'none', 'done');
    return { status: 200, body: { paymentStatus: 'aguardando-pagamento', copyPaste, paymentExpiresAt: expiresAt.toISOString() } };
  } catch (err) {
    const { status, kind } = classifyChargeError(err, stage);
    recordCharge(status, kind, stage);
    console.error('charge', stage, status, kind);
    return { status: 502, body: { error: 'falha ao gerar Pix', errorKind: kind, stage } };
  }
}


// ---------- Fila de repasse automático (DESLIGADA por padrão) ----------
// Preparada em 2026-12-28 com aprovação do dono para mexer/testar desligada.
// Nada aqui envia Pix enquanto AUTO_STORE_PAYOUT_ENABLED não for 'true'
// (além de PAYMENTS_ENABLED=true). Ligar exige, nesta ordem: variáveis da
// conta PJ efetivas no Render, limite de envio Pix liberado e configurado em
// AUTO_PAYOUT_DAILY_LIMIT_CENTS, escopos pix.send/gn.pix.send.read e webhook
// conferidos, tarifa de envio confirmada (quem paga é decisão do dono),
// AUTO_PAYOUT_CUTOFF_AT definido (data de corte: pedido pago antes dela não
// entra na fila, para não reenviar backlog já pago manualmente) e teste
// pequeno aprovado. Conta Efí da empresa continua opcional: com Efí, split
// direto na hora; outro banco recebe Pix desta fila.
//
// Regras de prazo (confirmadas pelo dono): loja até 24h da confirmação do
// Pix; rede/vendedor 48h do aceite/entrega (dueAt já gravado na comissão).
// Cartão não entra na promessa de 24h (liquidação própria).
//
// Fila persistente na coleção payoutQueue, escrita só pelo backend (regras
// do Firestore: dono e beneficiário leem a própria, ninguém escreve pelo
// aplicativo; pausa do dono fica em settings/payoutControl). Uma obrigação
// por pedido/loja e por comissão de rede/vendedor, id determinístico,
// claim transacional por precondição de updateTime, idEnvio determinístico
// por grupo+tentativa e conferência pelo idEnvio antes de repetir envio
// incerto: nunca paga duas vezes. Logs/diagnóstico sem chave Pix completa.
export function autoPayoutEnabled(env = process.env) {
  return env.PAYMENTS_ENABLED === 'true' && env.AUTO_STORE_PAYOUT_ENABLED === 'true';
}
export function autoPayoutDailyLimitCents(env = process.env) {
  const n = Number(env.AUTO_PAYOUT_DAILY_LIMIT_CENTS || 0);
  return Number.isInteger(n) && n > 0 ? n : 0;
}
export function autoPayoutCutoff(env = process.env) {
  const t = Date.parse(env.AUTO_PAYOUT_CUTOFF_AT || '');
  return Number.isFinite(t) ? new Date(t) : null;
}
export function payoutIdEnvioForOrder(orderId) {
  const hex = crypto.createHash('sha256').update('vendamigo-loja:' + orderId).digest('hex');
  return ('VMLOJA' + hex).slice(0, 32);
}
export function payoutObligationId(kind, sourceId) {
  return (kind === 'loja' ? 'loja_' : 'comissao_') + String(sourceId).replace(/[^A-Za-z0-9_-]/g, '_').slice(0, 120);
}
export function payoutGroupIdEnvio(obligationIds, attempt) {
  const hex = crypto.createHash('sha256')
    .update('vendamigo-fila:' + [...obligationIds].sort().join(',') + ':' + attempt).digest('hex');
  return ('VMFILA' + hex).slice(0, 32);
}
const pixKeyHash = key => crypto.createHash('sha256').update('vendamigo-pix:' + String(key || '').trim()).digest('hex').slice(0, 24);
export function storePayoutCents(order) {
  const calc = splitCalculation(order);
  if (calc) return calc.companyCents;
  const company = Number(order?.companyShareCents);
  const total = Number(order?.totalCents || 0);
  return Number.isInteger(company) && company > 0 && company < total ? company : null;
}
let lastPayoutState = { lastPayoutStatus: 0, lastPayoutErrorKind: 'not_checked', lastPayoutAt: null };
export function lastPayoutDiagnostics() { return { ...lastPayoutState }; }
function recordPayout(status, kind) {
  lastPayoutState = { lastPayoutStatus: status, lastPayoutErrorKind: kind, lastPayoutAt: new Date().toISOString() };
}
export function classifyPayoutError(err) {
  const status = Number.isInteger(err?.status) ? err.status : 0;
  const nome = String(err?.efiNome || '');
  if (/limite|pagamento_negado|saldo/.test(nome)) return { status, kind: 'limit_or_denied' };
  if (nome === 'chave_invalida') return { status, kind: 'invalid_pix_key' };
  if (status === 403 || nome === 'acesso_negado') return { status, kind: 'forbidden_scope' };
  if (status === 422) return { status, kind: 'limit_or_denied' };
  if (status === 429) return { status, kind: 'rate_limited' };
  const c = classifyEfiTokenError(err);
  return { status: c.status, kind: c.kind };
}
const payoutNow = deps => (deps.now ? deps.now() : new Date());
const toDate = v => {
  if (!v) return null;
  const d = v instanceof Date ? v : new Date(v);
  return Number.isNaN(d.getTime()) ? null : d;
};
// Dia do limite diário no fuso do dono (America/Bahia), sem depender do
// relógio UTC do Render.
export function payoutLimitDay(date) {
  return new Intl.DateTimeFormat('en-CA', { timeZone: 'America/Bahia', year: 'numeric', month: '2-digit', day: '2-digit' }).format(date);
}
function payoutDeps(env, deps) {
  return {
    read: deps.fsGet || ((coll, id) => fsGet(env, coll, id)),
    readRaw: deps.fsGetRaw || ((coll, id) => fsGetRaw(env, coll, id)),
    commit: deps.fsCommit || (w => fsCommit(env, w)),
    queryWhere: deps.fsQueryWhere || ((coll, field, op, value, limit) => fsQueryWhere(env, coll, field, op, value, limit)),
    queryEquals: deps.fsQueryEquals || ((coll, field, value) => fsQueryEquals(env, coll, field, value)),
    efi: deps.efiJson || ((path, init) => efiJson(env, path, init)),
  };
}
// Pausa operacional do dono (settings/payoutControl.paused). Cache curto
// para o /health não ler o Firestore a cada chamada.
let payoutPausedCache = { value: false, exp: 0 };
export async function payoutPaused(env = process.env, deps = {}) {
  if (deps.payoutPaused !== undefined) return !!deps.payoutPaused;
  if (!autoPayoutEnabled(env)) return false;
  if (!deps.fsGet && payoutPausedCache.exp > Date.now()) return payoutPausedCache.value;
  const { read } = payoutDeps(env, deps);
  const control = await read('settings', 'payoutControl').catch(() => null);
  const value = control?.paused === true;
  if (!deps.fsGet) payoutPausedCache = { value, exp: Date.now() + 60 * 1000 };
  return value;
}
async function beneficiaryPixInfo(env, obligation, deps) {
  const { read } = payoutDeps(env, deps);
  if (obligation.kind === 'loja') {
    const priv = obligation.companyId ? await read('companyPrivate', obligation.companyId).catch(() => null) : null;
    return { key: String(priv?.storePixKey || '').trim(), isEfi: priv?.storePixIsEfi === true };
  }
  if (obligation.personType === 'salesRep') {
    const priv = obligation.salesRepId ? await read('salesRepPrivate', obligation.salesRepId).catch(() => null) : null;
    return { key: String(priv?.pixKey || '').trim(), isEfi: priv?.pixIsEfi === true };
  }
  const priv = obligation.sellerId ? await read('sellerPrivate', obligation.sellerId).catch(() => null) : null;
  return { key: String(priv?.pixKey || '').trim(), isEfi: priv?.pixIsEfi === true };
}
async function beneficiaryPix(env, obligation, deps) {
  return (await beneficiaryPixInfo(env, obligation, deps)).key;
}
const validPixKey = key => !!key && !/\s/.test(key) && key.length <= 120;
async function writePayoutFields(env, orderId, fields, deps) {
  const { commit } = payoutDeps(env, deps);
  await commit([
    { coll: 'orders', id: orderId, fields },
    { coll: 'orderTracking', id: orderId, fields },
  ]);
}
// Espelho no pedido para o Financeiro/arquivamento continuarem enxergando o
// estado sem ler a fila. Sem percentual/valor da parte do aplicativo.
function orderMirrorFields(obligation, now) {
  const map = { aguardando: 'agendado', enviando: 'processando', enviado: 'enviado', falhou: 'agendado', cancelado: 'cancelado' };
  return {
    storePayoutStatus: obligation.status === 'enviado' && obligation.paidAt ? 'realizado' : (map[obligation.status] || 'agendado'),
    storePayoutCents: obligation.amountCents,
    storePayoutDueAt: toDate(obligation.dueAt),
    storePayoutIdEnvio: obligation.idEnvio || '',
    storePayoutErrorKind: obligation.errorKind || obligation.substatus || '',
    storePayoutUpdatedAt: now, updatedAt: now,
    ...(obligation.paidAt ? { storePayoutPaidAt: toDate(obligation.paidAt) } : {}),
    ...(obligation.e2eId ? { storePayoutE2eId: obligation.e2eId } : {}),
  };
}
async function mirrorObligation(env, obligation, deps, now) {
  const { commit } = payoutDeps(env, deps);
  const writes = [];
  if (obligation.kind === 'loja' && obligation.orderId) {
    const fields = orderMirrorFields(obligation, now);
    writes.push({ coll: 'orders', id: obligation.orderId, fields }, { coll: 'orderTracking', id: obligation.orderId, fields });
  } else if (obligation.shareId) {
    const fields = {
      autoPayoutStatus: obligation.status, autoPayoutSubstatus: obligation.substatus || '',
      autoPayoutDueAt: toDate(obligation.dueAt), autoPayoutIdEnvio: obligation.idEnvio || '',
      updatedAt: now,
      ...(obligation.paidAt ? { paid: true, payoutStatus: 'paga', paidAt: toDate(obligation.paidAt) } : {}),
    };
    writes.push({ coll: 'commissionShares', id: obligation.shareId, fields });
  }
  if (writes.length) await commit(writes).catch(() => {});
}
async function createObligation(env, fields, deps, now) {
  const { commit, read } = payoutDeps(env, deps);
  const existing = await read('payoutQueue', fields.id).catch(() => null);
  if (existing) return { created: false, obligation: { id: fields.id, ...existing } };
  const obligation = {
    status: 'aguardando', substatus: '', errorKind: '', attempts: 0,
    groupId: '', idEnvio: '', e2eId: '', limitDay: '', reservedCents: 0,
    nextAttemptAt: null, sentAt: null, paidAt: null, recoveryStatus: '',
    createdAt: now, updatedAt: now, ...fields,
  };
  try {
    await commit([{ coll: 'payoutQueue', id: fields.id, fields: obligation, createOnly: true }]);
  } catch {
    const again = await read('payoutQueue', fields.id).catch(() => null);
    if (again) return { created: false, obligation: { id: fields.id, ...again } };
    throw new Error('fila indisponivel');
  }
  await mirrorObligation(env, obligation, deps, now);
  return { created: true, obligation };
}
export async function enqueueStorePayout(env, order, deps = {}) {
  const orderId = order?.id;
  if (!orderId) return { skipped: 'sem_pedido' };
  if (!autoPayoutEnabled(env)) { recordPayout(0, 'disabled'); return { skipped: 'disabled' }; }
  if (order.splitStatus === 'dividido-na-hora') return { skipped: 'split' };
  if (order.paymentStatus !== 'pago' || order.payment !== 'Pix pelo aplicativo (QR Code)')
    return { skipped: 'nao_pix_pago' };
  if (order.status === 'cancelado' || ['pendente', 'devolvido'].includes(order.refundStatus))
    return { skipped: 'cancelado' };
  if (order.companyPayoutStatus === 'repassado' || order.storePayoutStatus === 'realizado')
    return { skipped: 'ja_repassado' };
  const now = payoutNow(deps);
  const paidAt = toDate(order.paymentUpdatedAt) || now;
  const cutoff = autoPayoutCutoff(env);
  if (deps.requireCutoff && !cutoff) return { skipped: 'sem_data_corte' };
  if (cutoff && paidAt < cutoff) return { skipped: 'antes_data_corte' };
  const cents = storePayoutCents(order);
  if (!cents) return { skipped: 'sem_valor_loja' };
  const draft = { kind: 'loja', companyId: order.companyId || '' };
  const { key, isEfi } = await beneficiaryPixInfo(env, draft, deps);
  const dueAt = new Date(paidAt.getTime() + 24 * 3600 * 1000);
  const { created, obligation } = await createObligation(env, {
    id: payoutObligationId('loja', orderId), kind: 'loja', orderId,
    companyId: order.companyId || '', sellerId: '', salesRepId: '', personType: 'loja', shareId: '',
    amountCents: cents, eligibleAt: paidAt, dueAt, directEfi: isEfi,
    pixKeyHash: validPixKey(key) ? pixKeyHash(key) : '',
    substatus: validPixKey(key) ? '' : 'falta-chave',
  }, deps, now);
  recordPayout(200, created ? 'queued' : 'already_queued');
  return { queued: true, created, cents, dueAt: dueAt.toISOString(), obligationId: obligation.id };
}
export async function enqueueSharePayout(env, share, deps = {}) {
  if (!share?.id) return { skipped: 'sem_comissao' };
  if (!autoPayoutEnabled(env)) return { skipped: 'disabled' };
  if (!['seller', 'salesRep'].includes(share.personType)) return { skipped: 'sem_pessoa' };
  if (share.paid || ['paga', 'cancelada', 'ajuste', 'aguardando-liquidacao'].includes(share.payoutStatus))
    return { skipped: 'nao_pagavel' };
  const dueAt = toDate(share.dueAt);
  const cents = Number(share.amountCents || 0);
  if (!dueAt || !Number.isInteger(cents) || cents <= 0) return { skipped: 'sem_vencimento_valor' };
  const now = payoutNow(deps);
  const cutoff = autoPayoutCutoff(env);
  if (deps.requireCutoff && !cutoff) return { skipped: 'sem_data_corte' };
  if (cutoff && dueAt < cutoff) return { skipped: 'antes_data_corte' };
  const draft = { kind: share.personType === 'salesRep' ? 'vendedor' : 'rede', personType: share.personType, sellerId: share.sellerId || '', salesRepId: share.salesRepId || '' };
  const { key, isEfi } = await beneficiaryPixInfo(env, draft, deps);
  // Conta Efí marcada: caminho direto quando ativado — elegível já no marco
  // do aceite/entrega, sem esperar as 48h. Outro banco: elegível no vencimento.
  const startedAt = toDate(share.payoutStartedAt);
  const eligibleAt = isEfi ? (startedAt && startedAt < dueAt ? startedAt : now) : dueAt;
  const { created, obligation } = await createObligation(env, {
    id: payoutObligationId('comissao', share.id), kind: draft.kind, orderId: share.orderId || '',
    companyId: share.companyId || '', sellerId: share.sellerId || '', salesRepId: share.salesRepId || '',
    personType: share.personType, shareId: share.id,
    amountCents: cents, eligibleAt, dueAt, directEfi: isEfi,
    pixKeyHash: validPixKey(key) ? pixKeyHash(key) : '',
    substatus: validPixKey(key) ? '' : 'falta-chave',
  }, deps, now);
  return { queued: true, created, cents, dueAt: dueAt.toISOString(), obligationId: obligation.id };
}
// Compatibilidade com o caminho antigo: agendar = entrar na fila e tentar
// processar (o worker também roda por intervalo/endpoint quando ligado).
export async function scheduleStorePayout(env, order, deps = {}) {
  const r = await enqueueStorePayout(env, order, deps);
  if (!r.queued) return r;
  if (deps.processNow !== false) {
    const run = deps.processPayoutQueue || (() => processPayoutQueue(env, deps));
    payoutQueueChain = payoutQueueChain.then(run, run);
    if (deps.awaitProcess) await payoutQueueChain;
  }
  return { scheduled: true, cents: r.cents, dueAt: r.dueAt };
}
let payoutQueueChain = Promise.resolve();
export async function executeStorePayout(env, orderId, deps = {}) {
  if (!autoPayoutEnabled(env)) return { skipped: 'disabled' };
  const { read } = payoutDeps(env, deps);
  const obligation = await read('payoutQueue', payoutObligationId('loja', orderId)).catch(() => null);
  if (obligation?.status === 'enviado') return { skipped: 'ja_enviado' };
  if (!obligation) {
    const order = await read('orders', orderId).catch(() => null);
    if (!order) return { skipped: 'sem_pedido' };
    const r = await enqueueStorePayout(env, { ...order, id: orderId }, deps);
    if (!r.queued) return r;
  }
  return processPayoutQueue(env, deps);
}
async function updateObligations(env, obligations, fields, deps, now, { claim = false } = {}) {
  const { commit } = payoutDeps(env, deps);
  const writes = obligations.map(o => ({
    coll: 'payoutQueue', id: o.id,
    fields: { ...fields, updatedAt: now },
    ...(claim && o._updateTime ? { updateTime: o._updateTime } : {}),
  }));
  await commit(writes);
  for (const o of obligations) {
    Object.assign(o, fields, { updatedAt: now });
    await mirrorObligation(env, o, deps, now);
  }
}
async function reconcileGroup(env, group, deps, now) {
  // Envio incerto: confere na Efí pelo idEnvio antes de qualquer repetição.
  const { efi } = payoutDeps(env, deps);
  const idEnvio = group[0].idEnvio;
  if (!idEnvio) {
    await updateObligations(env, group, { status: 'falhou', substatus: 'conferencia-incerta', errorKind: 'sem_id_envio', nextAttemptAt: new Date(now.getTime() + 15 * 60 * 1000) }, deps, now);
    return { reconciled: 'sem_id_envio' };
  }
  let sent;
  try {
    sent = await efi('/v2/gn/pix/enviados/id-envio/' + encodeURIComponent(idEnvio));
  } catch (err) {
    if (err?.status === 404) {
      // A Efí não conhece o envio: pode tentar de novo (nova tentativa).
      await updateObligations(env, group, { status: 'falhou', substatus: '', errorKind: 'nao_encontrado', nextAttemptAt: now }, deps, now);
      return { reconciled: 'nao_encontrado' };
    }
    await updateObligations(env, group, { substatus: 'conferencia-incerta', errorKind: classifyPayoutError(err).kind, nextAttemptAt: new Date(now.getTime() + 15 * 60 * 1000) }, deps, now);
    return { reconciled: 'incerto' };
  }
  const total = group.reduce((s, o) => s + Number(o.amountCents || 0), 0);
  if (amountToCents(sent.valor) !== total) {
    await updateObligations(env, group, { substatus: 'conferencia-incerta', errorKind: 'valor_divergente', nextAttemptAt: new Date(now.getTime() + 60 * 60 * 1000) }, deps, now);
    return { reconciled: 'valor_divergente' };
  }
  if (sent.status === 'REALIZADO') {
    await updateObligations(env, group, {
      status: 'enviado', substatus: '', errorKind: '', paidAt: now,
      e2eId: String(sent.endToEndId || sent.e2eId || group[0].e2eId || ''),
    }, deps, now);
    recordPayout(200, 'realizado');
    return { reconciled: 'realizado' };
  }
  if (sent.status === 'NAO_REALIZADO') {
    await updateObligations(env, group, {
      status: 'falhou', substatus: '', errorKind: 'nao_realizado', reservedCents: 0, limitDay: '',
      nextAttemptAt: new Date(now.getTime() + 15 * 60 * 1000),
    }, deps, now);
    return { reconciled: 'nao_realizado' };
  }
  await updateObligations(env, group, { substatus: 'conferencia-incerta', nextAttemptAt: new Date(now.getTime() + 15 * 60 * 1000) }, deps, now);
  return { reconciled: 'processando' };
}
async function obligationStillValid(env, obligation, deps, now) {
  const { read } = payoutDeps(env, deps);
  if (obligation.kind === 'loja') {
    const order = await read('orders', obligation.orderId).catch(() => null);
    if (!order) return 'cancelado';
    if (order.status === 'cancelado' || order.paymentStatus === 'estornado' || ['pendente', 'devolvido'].includes(order.refundStatus))
      return obligation.status === 'enviado' ? 'recuperacao' : 'cancelado';
    if (order.splitStatus === 'dividido-na-hora' || order.companyPayoutStatus === 'repassado') return 'cancelado';
    return 'ok';
  }
  const share = await read('commissionShares', obligation.shareId).catch(() => null);
  if (!share) return 'cancelado';
  if (share.payoutStatus === 'cancelada' || share.adjustmentStatus === 'pendente')
    return obligation.status === 'enviado' ? 'recuperacao' : 'cancelado';
  if (share.paid || share.payoutStatus === 'paga') return obligation.status === 'enviado' ? 'ok' : 'cancelado';
  const order = obligation.orderId ? await read('orders', obligation.orderId).catch(() => null) : null;
  if (order && (order.status === 'cancelado' || order.paymentStatus === 'estornado'))
    return obligation.status === 'enviado' ? 'recuperacao' : 'cancelado';
  return 'ok';
}
export async function processPayoutQueue(env, deps = {}) {
  if (!autoPayoutEnabled(env)) { recordPayout(0, 'disabled'); return { skipped: 'disabled' }; }
  const now = payoutNow(deps);
  const { read, queryWhere } = payoutDeps(env, deps);
  const summary = { queued: 0, sent: 0, failed: 0, cancelled: 0, reconciled: 0, waitingLimit: 0, waitingKey: 0 };
  // Varredura de recuperação (reinício/sono do Render): cria obrigações que
  // faltam só a partir da data de corte, nunca do backlog antigo.
  if (deps.sweep !== false) {
    const paidOrders = await queryWhere('orders', 'paymentStatus', 'EQUAL', 'pago', 200).catch(() => []);
    for (const order of paidOrders) {
      const r = await enqueueStorePayout(env, order, { ...deps, requireCutoff: true }).catch(() => null);
      if (r?.created) summary.queued++;
    }
    const shares = await queryWhere('commissionShares', 'payoutStatus', 'EQUAL', 'pendente', 200).catch(() => []);
    for (const share of shares) {
      const r = await enqueueSharePayout(env, share, { ...deps, requireCutoff: true }).catch(() => null);
      if (r?.created) summary.queued++;
    }
  }
  let obligations = await queryWhere('payoutQueue', 'status', 'IN', ['aguardando', 'falhou', 'enviando', 'enviado'], 300).catch(() => []);
  // Cancelamento/recuperação antes de qualquer envio novo.
  for (const o of obligations) {
    if (o.status === 'enviado' && o.recoveryStatus === 'pendente') continue;
    const validity = await obligationStillValid(env, o, deps, now);
    if (validity === 'cancelado' && o.status !== 'enviado') {
      await updateObligations(env, [o], { status: 'cancelado', substatus: '', reservedCents: 0, limitDay: '' }, deps, now).catch(() => {});
      summary.cancelled++;
    } else if (validity === 'recuperacao' && o.recoveryStatus !== 'pendente') {
      await updateObligations(env, [o], { recoveryStatus: 'pendente', substatus: 'recuperacao' }, deps, now).catch(() => {});
    }
  }
  obligations = obligations.filter(o => o.status !== 'cancelado');
  // Primeiro resolve envios incertos/em andamento.
  const sending = obligations.filter(o => o.status === 'enviando');
  const sendingGroups = new Map();
  for (const o of sending) {
    const key = o.groupId || o.id;
    if (!sendingGroups.has(key)) sendingGroups.set(key, []);
    sendingGroups.get(key).push(o);
  }
  for (const group of sendingGroups.values()) {
    if (group.some(o => toDate(o.nextAttemptAt) && toDate(o.nextAttemptAt) > now && o.substatus === 'conferencia-incerta')) continue;
    const r = await reconcileGroup(env, group, deps, now).catch(() => null);
    if (r) summary.reconciled++;
  }
  if (await payoutPaused(env, deps)) {
    recordPayout(0, 'paused');
    return { ...summary, paused: true };
  }
  const limitCents = autoPayoutDailyLimitCents(env);
  const today = payoutLimitDay(now);
  let usedToday = obligations
    .filter(o => o.limitDay === today && ['enviando', 'enviado'].includes(o.status))
    .reduce((s, o) => s + Number(o.reservedCents || o.amountCents || 0), 0);
  const eligible = obligations
    .filter(o => ['aguardando', 'falhou'].includes(o.status))
    .filter(o => !toDate(o.eligibleAt) || toDate(o.eligibleAt) <= now)
    .filter(o => !toDate(o.nextAttemptAt) || toDate(o.nextAttemptAt) <= now)
    // Conta Efí marcada (caminho direto) sai na frente; depois, vencimento
    // mais antigo primeiro.
    .sort((a, b) => (Number(b.directEfi === true) - Number(a.directEfi === true))
      || ((toDate(a.dueAt)?.getTime() || 0) - (toDate(b.dueAt)?.getTime() || 0)));
  const maxGroups = Number(deps.maxGroups || 20);
  let groupsDone = 0;
  const processed = new Set();
  for (const first of eligible) {
    if (groupsDone >= maxGroups) break;
    if (processed.has(first.id)) continue;
    // Chave atual do beneficiário: sem chave, fica aguardando (dono vê
    // falta-chave) e não bloqueia os outros.
    const key = await beneficiaryPix(env, first, deps);
    if (!validPixKey(key)) {
      if (first.substatus !== 'falta-chave')
        await updateObligations(env, [first], { substatus: 'falta-chave', errorKind: 'falta-chave' }, deps, now).catch(() => {});
      summary.waitingKey++;
      processed.add(first.id);
      continue;
    }
    const hash = pixKeyHash(key);
    const group = eligible.filter(o => !processed.has(o.id)
      && o.kind === first.kind
      && (o.companyId || '') === (first.companyId || '')
      && (o.sellerId || '') === (first.sellerId || '')
      && (o.salesRepId || '') === (first.salesRepId || '')
      && (!o.pixKeyHash || o.pixKeyHash === hash));
    group.forEach(o => processed.add(o.id));
    const total = group.reduce((s, o) => s + Number(o.amountCents || 0), 0);
    if (!limitCents || usedToday + total > limitCents) {
      // Sem limite configurado ou sem saldo de limite hoje: fica na fila,
      // vencimento mais antigo primeiro, dono vê o substatus limite.
      const tomorrow = new Date(now.getTime() + 6 * 3600 * 1000);
      await updateObligations(env, group, { substatus: 'limite', errorKind: 'limite_diario', nextAttemptAt: tomorrow }, deps, now).catch(() => {});
      summary.waitingLimit += group.length;
      continue;
    }
    const attempt = Math.max(...group.map(o => Number(o.attempts || 0))) + 1;
    const groupId = 'grupo_' + payoutGroupIdEnvio(group.map(o => o.id), attempt).slice(6, 22);
    const idEnvio = payoutGroupIdEnvio(group.map(o => o.id), attempt);
    // Claim transacional: só quem gravar enviando com a versão lida envia.
    try {
      await updateObligations(env, group, {
        status: 'enviando', substatus: '', errorKind: '', groupId, idEnvio,
        attempts: attempt, pixKeyHash: hash, limitDay: today,
        nextAttemptAt: null,
      }, deps, now, { claim: true });
      // Reserva de limite por obrigação (soma do grupo = total).
      const { commit } = payoutDeps(env, deps);
      await commit(group.map(o => ({ coll: 'payoutQueue', id: o.id, fields: { reservedCents: Number(o.amountCents || 0), updatedAt: now } })));
      group.forEach(o => { o.reservedCents = Number(o.amountCents || 0); });
    } catch {
      continue; // outra execução reivindicou; ela resolve
    }
    usedToday += total;
    groupsDone++;
    const { efi } = payoutDeps(env, deps);
    try {
      const res = await efi('/v3/gn/pix/' + encodeURIComponent(idEnvio), {
        method: 'PUT',
        body: JSON.stringify({
          valor: centsToAmount(total),
          pagador: { chave: efiAccountConfig(env).active.pixKey, infoPagador: 'Vendamigo repasse ' + group[0].kind },
          favorecido: { chave: key },
        }),
      });
      const done = res.status === 'REALIZADO';
      await updateObligations(env, group, {
        status: 'enviado', substatus: '', errorKind: '', sentAt: now,
        e2eId: String(res.e2eId || res.endToEndId || ''),
        ...(done ? { paidAt: now } : {}),
      }, deps, now);
      recordPayout(201, done ? 'realizado' : 'enviado');
      summary.sent += group.length;
    } catch (err) {
      const { status, kind } = classifyPayoutError(err);
      const uncertain = status === 0 || status >= 500;
      if (uncertain) {
        // Pode ter processado: fica enviando p/ conferência pelo idEnvio.
        await updateObligations(env, group, {
          substatus: 'conferencia-incerta', errorKind: kind,
          nextAttemptAt: new Date(now.getTime() + 15 * 60 * 1000),
        }, deps, now).catch(() => {});
      } else {
        const backoffMin = kind === 'limit_or_denied' ? 360 : Math.min(15 * 2 ** Math.min(attempt, 5), 360);
        await updateObligations(env, group, {
          status: 'falhou', substatus: kind === 'limit_or_denied' ? 'limite' : '',
          errorKind: kind, reservedCents: 0, limitDay: '',
          nextAttemptAt: new Date(now.getTime() + backoffMin * 60 * 1000),
        }, deps, now).catch(() => {});
        usedToday -= total;
      }
      recordPayout(status, kind);
      console.error('fila repasse', status, kind);
      summary.failed += group.length;
    }
  }
  return summary;
}
// Webhook de Pix enviado: reconsulta na Efí pelo idEnvio (nunca confia só no
// corpo) e fecha o grupo inteiro da fila; caminho antigo por pedido segue
// como reserva para repasses anteriores à fila.
export async function handleStorePayoutWebhook(env, idEnvio, deps = {}) {
  if (!idEnvio) return { ignored: 'sem idEnvio' };
  const { queryEquals } = payoutDeps(env, deps);
  const now = payoutNow(deps);
  const group = await queryEquals('payoutQueue', 'idEnvio', idEnvio).catch(() => []);
  if (group.length) {
    if (group.every(o => o.paidAt)) return { ok: true, duplicate: true };
    const r = await reconcileGroup(env, group, deps, now);
    return { ok: true, ...r };
  }
  const orders = await queryEquals('orders', 'storePayoutIdEnvio', idEnvio);
  if (!orders.length) return { ignored: 'pedido nao encontrado' };
  const order = orders[0];
  if (order.storePayoutStatus === 'realizado') return { ok: true, duplicate: true };
  const { efi } = payoutDeps(env, deps);
  let sent;
  try {
    sent = await efi('/v2/gn/pix/enviados/id-envio/' + encodeURIComponent(idEnvio));
  } catch { return { ignored: 'consulta falhou' }; }
  const cents = Number(order.storePayoutCents) || storePayoutCents(order);
  if (amountToCents(sent.valor) !== cents) return { ignored: 'valor divergente' };
  if (sent.status === 'REALIZADO') {
    await writePayoutFields(env, order.id, {
      storePayoutStatus: 'realizado', storePayoutPaidAt: now,
      storePayoutE2eId: String(sent.endToEndId || sent.e2eId || order.storePayoutE2eId || ''),
      storePayoutErrorKind: '', storePayoutUpdatedAt: now, updatedAt: now,
    }, deps);
    recordPayout(200, 'realizado');
    return { ok: true };
  }
  if (sent.status === 'NAO_REALIZADO') {
    await writePayoutFields(env, order.id, {
      storePayoutStatus: 'pendente-manual', storePayoutErrorKind: 'nao_realizado',
      storePayoutUpdatedAt: now, updatedAt: now,
    }, deps);
    recordPayout(200, 'nao_realizado');
    return { ok: true, manual: true };
  }
  return { ignored: 'status ' + String(sent.status || '') };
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
  // Recuperação: servidor dormiu/reiniciou; consultar o pedido pago com
  // repasse na fila acorda o worker (claim/idEnvio impedem duplicar).
  // Desligado: nada acontece e o saque manual segue valendo.
  if (autoPayoutEnabled(env) && order.paymentStatus === 'pago' &&
      ['agendado', 'processando'].includes(order.storePayoutStatus || '')) {
    const run = deps.processPayoutQueue || (() => processPayoutQueue(env, deps));
    payoutQueueChain = payoutQueueChain.then(run, run);
  }
  return {
    status: 200,
    body: {
      paymentStatus: order.paymentStatus || 'aguardando-provedor',
      cardStatus: order.cardStatus || '',
      settlementStatus: order.settlementStatus || '',
      copyPaste: order.paymentStatus === 'aguardando-pagamento' ? (order.paymentCopyPaste || '') : '',
      paymentExpiresAt: order.paymentExpiresAt || null,
    },
  };
}

export async function markPaid(env, txid, deps = {}) {
  const efi = deps.efiJson || ((path, init) => efiJson(env, path, init));
  const read = deps.fsGet || ((coll, id) => fsGet(env, coll, id));
  const query = deps.fsQueryEquals || ((coll, field, value) => fsQueryEquals(env, coll, field, value));
  const commit = deps.fsCommit || (w => fsCommit(env, w));
  // Reconsulta na Efí: nunca confiar só no corpo do webhook.
  const cob = await efi('/v2/cob/' + encodeURIComponent(txid));
  if (cob.status !== 'CONCLUIDA') return { ignored: 'status ' + cob.status, cobStatus: cob.status || '' };
  if (cob.chave !== efiAccountConfig(env).active.pixKey) return { ignored: 'chave divergente' };
  const orders = await query('orders', 'paymentChargeId', txid);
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
      const priv = await read('productDigitalPrivate', item.productId);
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
      const shares = await query('commissionShares', 'orderId', order.id);
      for (const s of shares) writes.push({ coll: 'commissionShares', id: s.id, fields: { payoutStatus: 'pendente', dueAt: new Date(now.getTime() + 48 * 3600 * 1000), payoutStartedAt: now, updatedAt: now } });
    }
  }
  // Baixa de estoque no pagamento confirmado, sem duplicar (stockApplied).
  if (!order.stockApplied) {
    fields.stockApplied = true;
    for (const item of (order.items || []).filter(i => i.productId)) {
      const prod = await read('products', item.productId).catch(() => null);
      if (prod && Number.isInteger(prod.stockQty))
        writes.push({ coll: 'products', id: item.productId, fields: { stockQty: Math.max(0, prod.stockQty - Number(item.qty || 0)), updatedAt: now } });
    }
  }
  writes.push({ coll: 'orders', id: order.id, fields }, { coll: 'orderTracking', id: order.id, fields });
  await commit(writes);
  // Repasse à loja entra na fila (até 24h) só se o automático estiver
  // ligado; desligado ou já dividido por split: nada entra nem envia.
  try {
    await (deps.scheduleStorePayout || (o => scheduleStorePayout(env, o, deps)))({ ...order, ...fields });
  } catch (err) { console.error('agendar repasse', classifyPayoutError(err).kind); }
  return { ok: true };
}

async function registerWebhook(env, baseUrl) {
  const webhookUrl = baseUrl + '/webhook?hmac=' + webhookHmac(env.WEBHOOK_SECRET) + '&ignorar=';
  await efiJson(env, '/v2/webhook/' + encodeURIComponent(efiAccountConfig(env).active.pixKey), {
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
  const account = efiAccountConfig(env).active;
  const fingerprint = crypto.createHash('sha256')
    .update(String(env.WEBHOOK_SECRET || '') + '\n' + account.pixKey).digest('hex');
  return [env.EFI_ENV || 'homologacao', account.account, env.PUBLIC_BASE_URL || '', fingerprint].join('|');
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
  if (!baseUrl || !present(env.WEBHOOK_SECRET) || !pixKeyPresent(efiAccountConfig(env).active.pixKey)) {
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


// ---------- Cartão de crédito digitado (DESLIGADO por padrão) ----------
// Escolha do dono em 2026-12-22: cartão digitado no aplicativo, à vista 1x,
// sem salvar cartão nesta etapa. O número/CVV nunca chegam aqui: a biblioteca
// oficial da Efí tokeniza no navegador do cliente e o servidor recebe só
// payment_token + tds_identifier + dados do titular exigidos pela Efí.
// Só liga com CARD_PAYMENTS_ENABLED=true (além de PAYMENTS_ENABLED=true),
// depois da ativação na Efí (conta Efí Pro, ramo de atividade, formulário de
// utilização/limite de cartão não presente, API de Emissão de Cobranças na
// aplicação Vendamigo em produção e homologação, Identificador de Conta em
// EFI_ACCOUNT_ID) e de teste pequeno aprovado pelo dono. Credenciais da API
// Cobranças: EFI_CARD_CLIENT_ID/EFI_CARD_CLIENT_SECRET se existirem, senão as
// mesmas EFI_CLIENT_ID/EFI_CLIENT_SECRET da aplicação; ambiente
// EFI_CARD_ENV (homologacao|producao), senão EFI_ENV. A API Cobranças usa
// OAuth2 Basic (POST /v1/authorize), sem o certificado mTLS do Pix.
// Aprovado != liquidado: crédito à vista liquida em até 31 dias; a comissão
// é calculada na aprovação, mas a fila de 48h só começa na liquidação
// (status paid), salvo decisão futura do dono de adiantar do caixa.
const EFI_CARD_BASE = {
  homologacao: 'https://cobrancas-h.api.efipay.com.br',
  producao: 'https://cobrancas.api.efipay.com.br',
};
export function cardEnabled(env = process.env) {
  return env.PAYMENTS_ENABLED === 'true' && env.CARD_PAYMENTS_ENABLED === 'true';
}
export function cardEnvironment(env = process.env) {
  const v = env.EFI_CARD_ENV || env.EFI_ENV || 'homologacao';
  return v === 'producao' ? 'producao' : 'homologacao';
}
export function cardConfig(env = process.env) {
  if (!cardEnabled(env) || !present(env.EFI_ACCOUNT_ID))
    return { enabled: false, environment: cardEnvironment(env) === 'producao' ? 'production' : 'sandbox' };
  // O Identificador de Conta (payee_code) é público por desenho: vai no
  // script de tokenização no navegador. Não é segredo.
  return {
    enabled: true,
    accountId: String(env.EFI_ACCOUNT_ID).trim(),
    environment: cardEnvironment(env) === 'producao' ? 'production' : 'sandbox',
    installments: 1,
  };
}
export function cardNotificationHmac(secret) {
  return crypto.createHmac('sha256', String(secret || '')).update('vendamigo-card-notification').digest('hex');
}
let lastCardState = { lastCardStatus: 0, lastCardErrorKind: 'not_checked', lastCardAt: null };
export function lastCardDiagnostics() { return { ...lastCardState }; }
function recordCard(status, kind) {
  lastCardState = { lastCardStatus: status, lastCardErrorKind: kind, lastCardAt: new Date().toISOString() };
}
export function classifyCardError(err) {
  const status = Number.isInteger(err?.status) ? err.status : 0;
  if (err?.cardKind) return { status, kind: err.cardKind };
  if (status === 401) return { status, kind: 'unauthorized' };
  if (status === 403) return { status, kind: 'forbidden_scope' };
  if (status === 422 || status === 400) return { status, kind: 'bad_request' };
  if (status === 429) return { status, kind: 'rate_limited' };
  const c = classifyEfiTokenError(err);
  return { status: c.status, kind: c.kind };
}
const digitsOnly = v => String(v || '').replace(/\D/g, '');
export function validCpf(raw) {
  const cpf = digitsOnly(raw);
  if (!/^\d{11}$/.test(cpf) || /^(\d)\1{10}$/.test(cpf)) return false;
  for (const len of [9, 10]) {
    let sum = 0;
    for (let i = 0; i < len; i++) sum += Number(cpf[i]) * (len + 1 - i);
    const check = (sum * 10) % 11 % 10;
    if (check !== Number(cpf[len])) return false;
  }
  return true;
}
// Só os dados do titular que a Efí exige; nada disso é gravado no Firestore.
export function validateCardCustomer(customer) {
  const c = customer || {};
  const name = String(c.name || '').trim().slice(0, 100);
  const cpf = digitsOnly(c.cpf);
  const email = String(c.email || '').trim().slice(0, 120);
  const phone = digitsOnly(c.phone || c.phone_number);
  const birth = String(c.birth || '').trim();
  const a = c.billingAddress || c.billing_address || c.address || {};
  const address = {
    street: String(a.street || '').trim().slice(0, 120),
    number: String(a.number || '').trim().slice(0, 20),
    neighborhood: String(a.neighborhood || '').trim().slice(0, 80),
    zipcode: digitsOnly(a.zipcode || a.cep),
    city: String(a.city || '').trim().slice(0, 80),
    complement: String(a.complement || '').trim().slice(0, 80),
    state: String(a.state || '').trim().toUpperCase().slice(0, 2),
  };
  if (name.length < 3 || !name.includes(' ')) return { error: 'nome do titular incompleto' };
  if (!validCpf(cpf)) return { error: 'CPF do titular invalido' };
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return { error: 'e-mail do titular invalido' };
  if (!/^\d{10,11}$/.test(phone)) return { error: 'telefone do titular invalido' };
  if (birth && !/^\d{4}-\d{2}-\d{2}$/.test(birth)) return { error: 'nascimento invalido' };
  if (!address.street || !address.number || !address.neighborhood || !/^\d{8}$/.test(address.zipcode) ||
      !address.city || !/^[A-Z]{2}$/.test(address.state)) return { error: 'endereco de cobranca incompleto' };
  return {
    customer: { name, cpf, email, phone_number: phone, ...(birth ? { birth } : {}), address },
    billingAddress: address,
  };
}
let efiCardTokenCache = { key: '', token: '', exp: 0 };
async function efiCardToken(env, deps = {}) {
  const account = efiAccountConfig(env).active;
  const id = env.EFI_CARD_CLIENT_ID || account.clientId || '';
  const secret = env.EFI_CARD_CLIENT_SECRET || account.clientSecret || '';
  const key = cardEnvironment(env) + ':' + crypto.createHash('sha256').update(id).digest('hex');
  if (efiCardTokenCache.key === key && efiCardTokenCache.token && efiCardTokenCache.exp > Date.now() + 60000)
    return efiCardTokenCache.token;
  const doFetch = deps.fetch || fetch;
  const res = await doFetch(EFI_CARD_BASE[cardEnvironment(env)] + '/v1/authorize', {
    method: 'POST',
    headers: {
      authorization: 'Basic ' + Buffer.from(id + ':' + secret).toString('base64'),
      'content-type': 'application/json',
    },
    body: JSON.stringify({ grant_type: 'client_credentials' }),
    signal: AbortSignal.timeout(15000),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.access_token) {
    const err = new Error('efi cobrancas auth'); err.status = res.status; throw err;
  }
  efiCardTokenCache = { key, token: data.access_token, exp: Date.now() + (data.expires_in || 3600) * 1000 };
  return data.access_token;
}
async function efiCardJson(env, path, init = {}, deps = {}) {
  const token = await efiCardToken(env, deps);
  const doFetch = deps.fetch || fetch;
  const res = await doFetch(EFI_CARD_BASE[cardEnvironment(env)] + path, {
    method: init.method || 'GET',
    headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' },
    body: init.body || undefined,
    signal: AbortSignal.timeout(20000),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    // Nunca repassar corpo/mensagem da Efí (pode trazer dado do cliente).
    const err = new Error('efi cobrancas ' + res.status); err.status = res.status; throw err;
  }
  return data;
}
const normalizeCharge = data => (data && typeof data === 'object' && data.data && typeof data.data === 'object' && !Array.isArray(data.data)) ? data.data : (data || {});
async function writeOrderFields(env, orderId, fields, deps) {
  const commit = deps.fsCommit || (w => fsCommit(env, w));
  await commit([
    { coll: 'orders', id: orderId, fields },
    { coll: 'orderTracking', id: orderId, fields },
  ]);
}
// Aplica o estado da cobrança Efí ao pedido, sem duplicar: aprovado libera
// digital e baixa estoque uma vez; liquidação (paid) inicia a fila de 48h.
export async function applyCardCharge(env, order, chargeRaw, deps = {}) {
  const charge = normalizeCharge(chargeRaw);
  const status = String(charge.status || '');
  const chargeId = String(charge.charge_id || charge.id || order.cardChargeId || '');
  const total = Number(charge.total);
  if (Number.isInteger(total) && total > 0 && total !== order.totalCents)
    return { ignored: 'valor divergente', errorKind: 'amount_mismatch' };
  const now = deps.now ? deps.now() : new Date();
  const read = deps.fsGet || ((coll, id) => fsGet(env, coll, id));
  const query = deps.fsQueryEquals || ((coll, field, value) => fsQueryEquals(env, coll, field, value));
  const commit = deps.fsCommit || (w => fsCommit(env, w));
  const base = {
    cardChargeId: chargeId, cardStatus: status, cardInstallments: 1,
    paymentChargeId: chargeId, paymentUpdatedAt: now, updatedAt: now,
  };
  if (status === 'approved' || status === 'paid') {
    if (order.paymentStatus === 'pago' && status === 'approved' && order.settlementStatus === 'aguardando-liquidacao')
      return { ok: true, duplicate: true, paymentStatus: 'pago', cardStatus: status, settlementStatus: order.settlementStatus };
    const settled = status === 'paid';
    const fields = {
      ...base, paymentStatus: 'pago',
      settlementStatus: settled ? 'liquidado' : 'aguardando-liquidacao',
      settlementExpectedAt: order.settlementExpectedAt || new Date(now.getTime() + 31 * 24 * 3600 * 1000),
      ...(settled ? { settledAt: order.settledAt || now } : {}),
    };
    const writes = [];
    const firstApproval = order.paymentStatus !== 'pago';
    if (firstApproval && order.hasDigital && order.digitalStatus !== 'liberado') {
      const delivered = [];
      for (const item of (order.items || []).filter(i => i.productType === 'digital')) {
        const priv = await read('productDigitalPrivate', item.productId);
        if (!priv || priv.companyId !== order.companyId || (!priv.contentUrl && !priv.accessInstructions))
          return { ignored: 'conteudo digital incompleto', errorKind: 'digital_incomplete' };
        delivered.push({ productId: item.productId, name: item.name, digitalKind: item.digitalKind || priv.digitalKind || 'ebook', contentUrl: priv.contentUrl || '', accessInstructions: priv.accessInstructions || '' });
      }
      const allDigital = !order.hasPhysical;
      fields.digitalStatus = 'liberado'; fields.digitalReleasedAt = now;
      fields.status = allDigital ? 'entregue' : (order.status === 'novo' ? 'confirmado' : order.status);
      if (allDigital) fields.deliveredAt = now;
      writes.push({ coll: 'digitalDeliveries', id: order.id, fields: { companyId: order.companyId, orderId: order.id, status: 'liberado', items: delivered, paymentConfirmedAt: now, releasedAt: now, updatedAt: now } });
    }
    if (firstApproval && !order.stockApplied) {
      fields.stockApplied = true;
      for (const item of (order.items || []).filter(i => i.productId)) {
        const prod = await read('products', item.productId).catch(() => null);
        if (prod && Number.isInteger(prod.stockQty))
          writes.push({ coll: 'products', id: item.productId, fields: { stockQty: Math.max(0, prod.stockQty - Number(item.qty || 0)), updatedAt: now } });
      }
    }
    // Comissão: calculada na aprovação; 48h só depois da liquidação.
    const shares = await query('commissionShares', 'orderId', order.id).catch(() => []);
    for (const s of shares) {
      if (s.paid || s.payoutStatus === 'paga' || s.payoutStatus === 'cancelada') continue;
      if (settled) {
        if (s.payoutStatus !== 'pendente' || !s.dueAt)
          writes.push({ coll: 'commissionShares', id: s.id, fields: { payoutStatus: 'pendente', dueAt: new Date(now.getTime() + 48 * 3600 * 1000), payoutStartedAt: now, updatedAt: now } });
      } else if (s.payoutStatus !== 'aguardando-liquidacao') {
        writes.push({ coll: 'commissionShares', id: s.id, fields: { payoutStatus: 'aguardando-liquidacao', dueAt: null, payoutStartedAt: null, updatedAt: now } });
      }
    }
    writes.push({ coll: 'orders', id: order.id, fields }, { coll: 'orderTracking', id: order.id, fields });
    await commit(writes);
    return { ok: true, paymentStatus: 'pago', cardStatus: status, settlementStatus: fields.settlementStatus, chargeId };
  }
  if (status === 'waiting') {
    if (order.paymentStatus === 'pago') return { ok: true, duplicate: true, paymentStatus: 'pago' };
    const fields = { ...base, paymentStatus: 'aguardando-autenticacao' };
    await writeOrderFields(env, order.id, fields, deps);
    return { ok: true, paymentStatus: 'aguardando-autenticacao', cardStatus: status, chargeId };
  }
  if (status === 'unpaid') {
    if (order.paymentStatus === 'pago') return { ignored: 'ja pago' };
    const fields = { ...base, paymentStatus: 'recusado' };
    await writeOrderFields(env, order.id, fields, deps);
    return { ok: true, paymentStatus: 'recusado', cardStatus: status, chargeId };
  }
  if (status === 'refunded' || status === 'chargeback') {
    const fields = { ...base, paymentStatus: 'estornado', refundStatus: 'pendente', settlementStatus: 'estornado' };
    const writes = [];
    const shares = await query('commissionShares', 'orderId', order.id).catch(() => []);
    for (const s of shares)
      if (!s.paid && s.payoutStatus !== 'paga')
        writes.push({ coll: 'commissionShares', id: s.id, fields: { payoutStatus: 'cancelada', dueAt: null, updatedAt: now } });
    writes.push({ coll: 'orders', id: order.id, fields }, { coll: 'orderTracking', id: order.id, fields });
    await commit(writes);
    return { ok: true, paymentStatus: 'estornado', cardStatus: status, chargeId };
  }
  return { ignored: 'status ' + status };
}
const cardLocks = new Map();
export async function createCardCharge(env, input = {}, deps = {}) {
  if (!cardEnabled(env)) { recordCard(503, 'card_disabled'); return { status: 503, body: { error: 'cartao ainda nao ligado', errorKind: 'card_disabled' } }; }
  const orderId = String(input.orderId || '');
  if (!orderId || orderId.length > 100) return { status: 400, body: { error: 'orderId invalido', errorKind: 'bad_request' } };
  if (cardLocks.has(orderId)) return { status: 409, body: { error: 'pagamento ja em andamento', errorKind: 'in_progress' } };
  cardLocks.set(orderId, true);
  try {
    const read = deps.fsGet || ((coll, id) => fsGet(env, coll, id));
    const efi = deps.efiCardJson || ((path, init) => efiCardJson(env, path, init, deps));
    const order = await read('orders', orderId);
    if (!order) { recordCard(404, 'order_not_found'); return { status: 404, body: { error: 'pedido nao encontrado', errorKind: 'order_not_found' } }; }
    if (order.paymentChannel !== 'aplicativo' || order.payment !== 'Cartão pelo aplicativo')
      return { status: 409, body: { error: 'pedido nao e cartao pelo aplicativo', errorKind: 'not_app_card' } };
    if (order.status === 'cancelado') return { status: 409, body: { error: 'pedido cancelado', errorKind: 'order_cancelled' } };
    if (['pendente', 'respondido', 'recusado'].includes(order.quoteStatus)) return { status: 409, body: { error: 'orçamento ainda não aceito pelo cliente', errorKind: 'quote_not_accepted' } };
    if (order.paymentStatus === 'pago')
      return { status: 200, body: { paymentStatus: 'pago', cardStatus: order.cardStatus || 'approved', settlementStatus: order.settlementStatus || '', duplicate: true } };
    if (Number.isInteger(input.totalCents) && input.totalCents !== order.totalCents) {
      recordCard(409, 'amount_mismatch');
      return { status: 409, body: { error: 'valor divergente', errorKind: 'amount_mismatch' } };
    }
    // Repetição sem duplicar: cobrança aprovada/aguardando 3DS já existe.
    if (order.cardChargeId && ['approved', 'waiting', 'paid'].includes(order.cardStatus)) {
      const synced = await syncCardCharge(env, { ...order, id: orderId }, deps).catch(() => null);
      const fresh = await read('orders', orderId).catch(() => order);
      return { status: 200, body: { paymentStatus: fresh?.paymentStatus || order.paymentStatus, cardStatus: fresh?.cardStatus || order.cardStatus, settlementStatus: fresh?.settlementStatus || '', duplicate: true, ...(synced?.ignored ? { syncIgnored: synced.ignored } : {}) } };
    }
    const company = order.companyId ? await read('companies', order.companyId).catch(() => null) : null;
    if (!company || company.active !== true)
      return { status: 409, body: { error: 'loja nao ativa', errorKind: 'store_inactive' } };
    const paymentToken = String(input.paymentToken || '').trim();
    const tdsIdentifier = String(input.tdsIdentifier || '').trim();
    if (!/^[A-Za-z0-9_-]{16,200}$/.test(paymentToken) || !/^[A-Za-z0-9_-]{8,100}$/.test(tdsIdentifier))
      return { status: 400, body: { error: 'token do cartao invalido', errorKind: 'bad_request' } };
    const checked = validateCardCustomer(input.customer);
    if (checked.error) return { status: 400, body: { error: checked.error, errorKind: 'bad_request' } };
    let callback = 'https://agua-e-gas-pedidos.firebaseapp.com/?v=41&pedido=' + encodeURIComponent(orderId);
    try {
      const u = new URL(String(input.challengeCallbackUrl || ''));
      if (ALLOWED_ORIGINS.includes(u.origin)) callback = u.href;
    } catch { /* usa o padrão */ }
    let notificationUrl = '';
    try {
      const u = new URL(env.PUBLIC_BASE_URL || '');
      if (u.protocol === 'https:' && present(env.WEBHOOK_SECRET))
        notificationUrl = env.PUBLIC_BASE_URL.replace(/\/$/, '') + '/card/notification?hmac=' + cardNotificationHmac(env.WEBHOOK_SECRET);
    } catch { /* sem notificação; consulta resolve */ }
    const payload = {
      items: [{ name: 'Pedido Vendamigo ' + orderId.slice(0, 6).toUpperCase(), value: order.totalCents, amount: 1 }],
      metadata: { custom_id: orderId, ...(notificationUrl ? { notification_url: notificationUrl } : {}) },
      customer: checked.customer,
      installments: 1,
      billing_address: checked.billingAddress,
      payment_token: paymentToken,
      tds_info: { tds_identifier: tdsIdentifier, challenge_callback_url: callback },
    };
    const now = deps.now ? deps.now() : new Date();
    const mask = String(input.cardMask || '').replace(/[^Xx*\d]/g, '').slice(0, 24);
    const brand = String(input.brand || '').toLowerCase().replace(/[^a-z]/g, '').slice(0, 20);
    await writeOrderFields(env, orderId, {
      cardAttempts: Number(order.cardAttempts || 0) + 1,
      cardMask: mask, cardBrand: brand, cardLast4: mask.replace(/\D/g, '').slice(-4),
      paymentUpdatedAt: now, updatedAt: now,
    }, deps);
    let charge;
    try {
      charge = normalizeCharge(await efi('/v1/charge/card', { method: 'POST', body: JSON.stringify(payload) }));
    } catch (err) {
      const { status, kind } = classifyCardError(err);
      recordCard(status, kind);
      console.error('cartao', status, kind);
      return { status: 502, body: { error: 'falha ao cobrar cartao', errorKind: kind } };
    }
    const applied = await applyCardCharge(env, { ...order, id: orderId }, charge, deps);
    if (applied.ignored) {
      recordCard(409, applied.errorKind || 'ignored');
      return { status: 409, body: { error: applied.ignored, errorKind: applied.errorKind || 'ignored' } };
    }
    recordCard(200, 'none');
    const challenge = charge.tds_challenge && typeof charge.tds_challenge === 'object'
      ? {
          ...(typeof charge.tds_challenge.html_template === 'string' ? { html_template: charge.tds_challenge.html_template } : {}),
          ...(charge.tds_challenge.form_data ? { form_data: charge.tds_challenge.form_data } : {}),
          ...(typeof charge.tds_challenge.action_url === 'string' ? { action_url: charge.tds_challenge.action_url } : {}),
        }
      : null;
    return {
      status: 200,
      body: {
        paymentStatus: applied.paymentStatus, cardStatus: applied.cardStatus,
        settlementStatus: applied.settlementStatus || '',
        ...(applied.paymentStatus === 'aguardando-autenticacao' && challenge ? { tdsChallenge: challenge } : {}),
      },
    };
  } finally {
    cardLocks.delete(orderId);
  }
}
export async function syncCardCharge(env, order, deps = {}) {
  if (!order?.cardChargeId) return { ignored: 'sem cobranca cartao' };
  const efi = deps.efiCardJson || ((path, init) => efiCardJson(env, path, init, deps));
  const charge = await efi('/v1/charge/' + encodeURIComponent(order.cardChargeId));
  return applyCardCharge(env, order, charge, deps);
}
export async function getCardStatus(env, orderId, deps = {}) {
  const read = deps.fsGet || ((coll, id) => fsGet(env, coll, id));
  let order = (await read('orderTracking', orderId)) || (await read('orders', orderId));
  if (!order) return { status: 404, body: { error: 'pedido nao encontrado' } };
  order = { ...order, id: orderId };
  // Não depender só da notificação: aguardando 3DS ou liquidação, reconsulta.
  if (cardEnabled(env) && order.cardChargeId &&
      (order.paymentStatus === 'aguardando-autenticacao' || order.settlementStatus === 'aguardando-liquidacao')) {
    try { await syncCardCharge(env, order, deps); } catch { /* devolve estado atual */ }
    const fresh = (await read('orderTracking', orderId)) || (await read('orders', orderId));
    if (fresh) order = { ...fresh, id: orderId };
  }
  return {
    status: 200,
    body: {
      paymentStatus: order.paymentStatus || 'aguardando-provedor',
      cardStatus: order.cardStatus || '',
      settlementStatus: order.settlementStatus || '',
      cardMask: order.cardMask || '',
    },
  };
}
// Notificação da API Cobranças: corpo traz só um token; o servidor consulta
// o histórico na Efí e reconsulta a cobrança antes de mudar o pedido.
export async function handleCardNotification(env, token, deps = {}) {
  if (!token || typeof token !== 'string' || token.length > 200) return { ignored: 'sem token' };
  const efi = deps.efiCardJson || ((path, init) => efiCardJson(env, path, init, deps));
  const query = deps.fsQueryEquals || ((coll, field, value) => fsQueryEquals(env, coll, field, value));
  const history = normalizeCharge(await efi('/v1/notification/' + encodeURIComponent(token)));
  const entries = Array.isArray(history) ? history : (Array.isArray(history?.data) ? history.data : []);
  const last = entries[entries.length - 1] || {};
  const chargeId = String(last.identifiers?.charge_id || last.charge_id || '');
  if (!chargeId) return { ignored: 'sem charge_id' };
  const orders = await query('orders', 'cardChargeId', chargeId);
  if (!orders.length) return { ignored: 'pedido nao encontrado' };
  return syncCardCharge(env, orders[0], deps);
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
      const text = chunks.length ? Buffer.concat(chunks).toString('utf8') : '';
      try { resolve(text ? JSON.parse(text) : {}); }
      catch {
        try { resolve(Object.fromEntries(new URLSearchParams(text))); }
        catch { resolve({}); }
      }
    });
    req.on('error', reject);
  });
}

export function createHandler(env = process.env, deps = {}) {
  const doCreateCharge = deps.createCharge || (orderId => createCharge(env, orderId));
  const doGetStatus = deps.getStatus || (orderId => getStatus(env, orderId));
  const doMarkPaid = deps.markPaid || (txid => markPaid(env, txid));
  const doRegisterWebhook = deps.registerWebhook || (baseUrl => registerWebhook(env, baseUrl));
  const doCreateCardCharge = deps.createCardCharge || (input => createCardCharge(env, input, deps));
  const doGetCardStatus = deps.getCardStatus || (orderId => getCardStatus(env, orderId, deps));
  const doCardNotification = deps.handleCardNotification || (token => handleCardNotification(env, token, deps));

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
      if (req.method === 'POST' && url.pathname === '/chat/ask') {
        const input = await readJsonBody(req);
        const r = handleChatAsk(env, input, req.socket?.remoteAddress || '');
        return sendJson(req, res, r.status, r.body);
      }
      if (req.method === 'GET' && url.pathname === '/card/config')
        return sendJson(req, res, 200, cardConfig(env));
      if (env.PAYMENTS_ENABLED !== 'true') return sendJson(req, res, 503, { error: 'pagamentos desligados' });
      if (req.method === 'POST' && url.pathname === '/card/charges') {
        const input = await readJsonBody(req);
        const r = await doCreateCardCharge(input);
        return sendJson(req, res, r.status, r.body);
      }
      if (req.method === 'GET' && url.pathname === '/card/status') {
        const orderId = url.searchParams.get('orderId') || '';
        if (!orderId || orderId.length > 100) return sendJson(req, res, 400, { error: 'orderId invalido' });
        const r = await doGetCardStatus(orderId);
        return sendJson(req, res, r.status, r.body);
      }
      if (req.method === 'POST' && url.pathname === '/card/notification') {
        if (!env.WEBHOOK_SECRET || !timingSafeEqual(url.searchParams.get('hmac') || '', cardNotificationHmac(env.WEBHOOK_SECRET)))
          return sendJson(req, res, 404, { error: 'nao encontrado' });
        const payload = await readJsonBody(req);
        const result = await doCardNotification(String(payload.notification || ''));
        return sendJson(req, res, 200, { ok: true, ignored: result?.ignored || '' });
      }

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
        const doPayoutWebhook = deps.handleStorePayoutWebhook || (id => handleStorePayoutWebhook(env, id, deps));
        for (const pix of payload.pix || []) {
          const idEnvio = pix.gnExtras?.idEnvio || pix.idEnvio;
          if (pix.tipo === 'SOLICITACAO' && idEnvio) results.push(await doPayoutWebhook(idEnvio));
          else if (pix.txid) results.push(await doMarkPaid(pix.txid));
        }
        return sendJson(req, res, 200, { ok: true, results: results.length });
      }
      if (req.method === 'POST' && url.pathname === '/admin/payouts/process') {
        // Worker da fila de repasses: só com token interno. Desligado,
        // devolve skipped sem tocar na Efí nem no Firestore.
        if (!env.ADMIN_TOKEN || !timingSafeEqual(req.headers.authorization || '', 'Bearer ' + env.ADMIN_TOKEN))
          return sendJson(req, res, 401, { error: 'nao autorizado' });
        const run = deps.processPayoutQueue || (() => processPayoutQueue(env, deps));
        const summary = await run();
        return sendJson(req, res, 200, { ok: true, ...summary });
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
  // Worker da fila de repasses: só existe com o automático ligado. Recupera
  // a fila ao subir (sono/reinício do Render) e varre a cada 5 minutos;
  // claim transacional + idEnvio impedem envio duplicado.
  if (autoPayoutEnabled(env) && deps.payoutWorker !== false) {
    const run = () => {
      const job = deps.processPayoutQueue || (() => processPayoutQueue(env, deps));
      payoutQueueChain = payoutQueueChain.then(job, job);
    };
    const first = setTimeout(run, 10000); first.unref?.();
    const timer = setInterval(run, 5 * 60 * 1000); timer.unref?.();
    server.on('close', () => { clearTimeout(first); clearInterval(timer); });
  }
  return server;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = Number(process.env.PORT || 10000);
  createServer().listen(port, () => {
    console.log('vendamigo-pagamentos ouvindo na porta ' + port +
      ' (pagamentos ' + (process.env.PAYMENTS_ENABLED === 'true' ? 'LIGADOS' : 'desligados') + ')');
  });
}
