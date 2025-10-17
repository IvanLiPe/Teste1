// server.js
require("dotenv").config();
const express = require("express");
const axios = require("axios");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const cookieParser = require("cookie-parser");
const { v4: uuidv4 } = require("uuid");

// ======================== CONFIG ========================
const app = express();

const SANKHYA_URL = process.env.SANKHYA_URL || "http://seu-servidor:8180"; // ex.: http://sankhya.seudominio:8180
const JWT_SECRET = process.env.JWT_SECRET || "dev-secret-change-me";
const PORT = Number(process.env.PORT || 3200);
const CORS_ORIGIN = process.env.CORS_ORIGIN || "http://localhost:5173"; // Vite dev server

app.use(
  cors({
    origin: CORS_ORIGIN,
    credentials: true,
    allowedHeaders: ["Content-Type", "Authorization"],
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
  })
);
app.use(express.json({ limit: "2mb" }));
app.use(cookieParser());

// Session store simples em memória: mapeia JTI (JWT) -> { jsessionid, ... }
const sessions = Object.create(null);

// ======================== HELPERS ========================
/**
 * Efetua login no Sankhya e retorna o cookie "JSESSIONID=..." (string completa, para header Cookie)
 */
async function sankhyaLogin(usuario, senha) {
  const payload = {
    serviceName: "MobileLoginSP.login",
    requestBody: {
      NOMUSU: { $: String(usuario) },
      INTERNO: { $: String(senha) },
      KEEPCONNECTED: { $: "S" },
    },
  };

  const { data } = await axios.post(
    `${SANKHYA_URL}/mge/service.sbr?serviceName=MobileLoginSP.login&outputType=json`,
    payload,
    { headers: { "Content-Type": "application/json" } }
  );

  const jsessionid = data?.responseBody?.jsessionid?.["$"];
  if (!jsessionid) {
    const msg = data?.statusMessage || "Falha ao autenticar no Sankhya";
    throw new Error(msg);
  }
  return `JSESSIONID=${jsessionid}`;
}

/**
 * Executa um SQL via DbExplorerSP.executeQuery e retorna array de objetos (mapeando fieldsMetadata -> rows)
 */
async function sankhyaQuery(jsessionCookie, sql) {
  const payload = {
    serviceName: "DbExplorerSP.executeQuery",
    requestBody: { sql: String(sql), outputType: "json" },
  };

  const { data } = await axios.post(
    `${SANKHYA_URL}/mge/service.sbr?serviceName=DbExplorerSP.executeQuery&outputType=json`,
    payload,
    {
      headers: {
        "Content-Type": "application/json",
        Cookie: jsessionCookie,
      },
      timeout: 60_000,
    }
  );

  const body = data?.responseBody || {};
  const rows = body?.rows || [];
  const fields = body?.fieldsMetadata || [];

  // Se vier array de arrays + fieldsMetadata, converte para objetos nomeados
  if (Array.isArray(rows) && Array.isArray(fields) && fields.length > 0 && Array.isArray(rows[0])) {
    const headers = fields.map((f) => f.alias || f.name || f.fieldName || f);
    return rows.map((arr) => {
      const obj = {};
      headers.forEach((h, i) => {
        obj[String(h).toUpperCase()] = arr[i];
      });
      return obj;
    });
  }

  // Se já vier como objetos, retorna como está
  return rows;
}

/**
 * Extrai sessão (JSESSIONID) a partir do Authorization: Bearer <jwt>
 */
function getSessionFromAuthHeader(req) {
  const auth = req.headers.authorization || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : null;
  if (!token) return null;
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    const sess = sessions[payload?.jti];
    return sess || null;
  } catch {
    return null;
  }
}

/** Converte 'YYYY-MM-DD' -> 'DD/MM/YYYY'. Se já estiver 'DD/MM/YYYY', mantém. */
function toBR(dateStr) {
  const s = String(dateStr || "").trim();
  if (!s) return s;
  // já BR?
  if (/^\d{2}\/\d{2}\/\d{4}$/.test(s)) return s;
  // ISO-10 (YYYY-MM-DD)
  const m = s.match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (m) return `${m[3]}/${m[2]}/${m[1]}`;
  return s;
}

// ======================== ROTAS ========================

// Healthcheck
app.get("/api/health", (req, res) => {
  res.json({ ok: true, at: new Date().toISOString() });
});

/**
 * Login do app: POST /api/auth/login
 * Body: { usuario, senha }
 * Retorna: { token, name, codusu, codvend }
 */
app.post("/api/auth/login", async (req, res) => {
  try {
    let { usuario, senha } = req.body || {};
    if (!usuario || !senha) return res.status(400).json({ erro: "Usuário e senha são obrigatórios." });

    const usuarioUpper = String(usuario).trim().toUpperCase();
    const safeUser = usuarioUpper.replace(/'/g, "''");

    // 1) Login no Sankhya (gera cookie JSESSIONID)
    const jsessionid = await sankhyaLogin(usuarioUpper, senha);

    // 2) Buscar dados do usuário
    const sqlUser = `
      SELECT CODUSU, NVL(CODVEND,0) AS CODVEND, NOMEUSU
        FROM TSIUSU
       WHERE UPPER(NOMEUSU) = '${safeUser}'
    `;
    const rows = await sankhyaQuery(jsessionid, sqlUser);
    const row = rows?.[0] || {};
    const codusu = Number(row.CODUSU ?? 0);
    const codvend = Number(row.CODVEND ?? 0);
    const name = String(row.NOMEUSU || usuarioUpper);

    // 3) Criar sessão do app (JTI -> JSESSIONID)
    const jti = uuidv4();
    sessions[jti] = {
      jsessionid,
      usuario: usuarioUpper,
      codusu: codusu || null,
      codvend: codvend || null,
      name,
      createdAt: new Date().toISOString(),
    };

    // 4) Emitir JWT com o JTI (não guardar dados sensíveis no token)
    const token = jwt.sign({ sub: usuarioUpper, jti }, JWT_SECRET, { expiresIn: "12h" });

    return res.json({ token, name, codusu, codvend });
  } catch (e) {
    console.error("Erro /api/auth/login:", e?.response?.data || e.message);
    return res.status(401).json({ erro: "Falha no login.", detalhes: e?.message || "Credenciais inválidas" });
  }
});

/**
 * Execução de SQL: POST /api/obter-reg
 * Body: { consulta: string, pageSize?: number, maxPages?: number }
 * Retorna: { rows: Array<object> }
 *
 * Compatível com src/lib/obterReg.ts
 */
app.post("/api/obter-reg", async (req, res) => {
  try {
    const sess = getSessionFromAuthHeader(req);
    if (!sess?.jsessionid) {
      return res.status(401).json({ erro: "Não autenticado." });
    }

    const { consulta } = req.body || {};
    if (!consulta) {
      return res.status(400).json({ erro: 'Parâmetro "consulta" obrigatório.' });
    }

    const rows = await sankhyaQuery(sess.jsessionid, consulta);
    return res.json({ rows: Array.isArray(rows) ? rows : [] });
  } catch (e) {
    console.error("Erro /api/obter-reg:", e?.response?.data || e.message);
    return res.status(500).json({ erro: "Falha ao executar consulta.", detalhes: e?.message });
  }
});

/**
 * Confirmação do pedido: POST /api/confirmar-pedido
 * Body: { nunota: number, observacao: string, email: string, dataEntrega: "YYYY-MM-DD" | "DD/MM/YYYY" }
 * Converte data para DD/MM/YYYY antes de enviar ao Sankhya.
 */
app.post("/api/confirmar-pedido", async (req, res) => {
  const { nunota, observacao, email, dataEntrega } = req.body || {};
  if (!nunota || !observacao || !email || !dataEntrega) {
    return res.status(400).json({ erro: "Campos obrigatórios: nunota, observacao, email, dataEntrega" });
  }

  try {
    const sess = getSessionFromAuthHeader(req);
    if (!sess?.jsessionid) return res.status(401).json({ erro: "Não autenticado." });

    // Converte 'YYYY-MM-DD' -> 'DD/MM/YYYY' (ou mantém caso já esteja BR)
    const dtBR = toBR(String(dataEntrega));

    const payload = {
      serviceName: "DatasetSP.save",
      requestBody: {
        entityName: "CabecalhoNota",
        fields: ["AD_OBSFORNDT", "AD_EMAILFORNDT", "DTPREVENT"],
        records: [
          {
            pk: { NUNOTA: Number(nunota) },
            values: {
              "0": String(observacao),
              "1": String(email),
              "2": dtBR,
            },
          },
        ],
      },
    };

    const { data } = await axios.post(
      `${SANKHYA_URL}/mge/service.sbr?serviceName=DatasetSP.save&outputType=json`,
      payload,
      {
        headers: {
          "Content-Type": "application/json",
          Cookie: sess.jsessionid,
        },
        timeout: 60_000,
      }
    );

    if (data?.status === "1" || data?.responseBody) {
      return res.json({ sucesso: true, dados: data });
    }
    return res.status(500).json({ erro: "Sankhya não confirmou a gravação.", detalhes: data });
  } catch (e) {
    console.error("Erro /api/confirmar-pedido:", e?.response?.data || e.message);
    return res.status(500).json({ erro: "Erro ao confirmar pedido", detalhes: e?.response?.data || e.message });
  }
});

/**
 * Atualiza um item de cotação (TGFITC) via DatasetSP.save
 * Body: { numcotacao: number, seqitemcot: number, values: Record<string, any> }
 * Converte datas DHENTREGA/DTLIMITE para DD/MM/YYYY se vierem como YYYY-MM-DD.
 */
app.post("/api/cotacao/atualizar-item", async (req, res) => {
  try {
    const sess = getSessionFromAuthHeader(req);
    if (!sess?.jsessionid) {
      return res.status(401).json({ erro: "Não autenticado." });
    }

    const { numcotacao, seqitemcot, values } = req.body || {};
    if (!numcotacao || !seqitemcot || !values || typeof values !== "object") {
      return res.status(400).json({ erro: "Campos obrigatórios: numcotacao, seqitemcot, values{}" });
    }

    // Campos aceitos em TGFITC (entidade ItemCotacao). Ajuste se necessário.
    const accepted = [
      "PRODUTO",
      "CODPROD",
      "COMPLDESC",
      "CONDPAGT",
      "ICMS",
      "VLRDESC",
      "IPI",
      "PRAZOPARC",
      "PERCDESC",
      // datas/strings
      "PRAZOENTREGA",   // ❗ novo (string ou data conforme seu dicionário)
      "DTLIMPRECO",     // ❗ novo (data)
      "FRETE",
      "ALIQIPI",
      "ALIQICMS",
      "MODFRETE",
      "TOTALPRODUTO",
      "EMPRESA",
      "QTDCOTADA",
      "CODVOL",
      "PRECO",
      "PRECOMOE",
      "CODMOEDA",
      "VLRSUBST",
      "VALPROPOSTA",
      "CONTROLE",
    ];

    // Filtra somente campos aceitos
    const filteredValues = {};
    for (const k of Object.keys(values)) {
      if (accepted.includes(k)) filteredValues[k] = values[k];
    }

    // Converte datas para DD/MM/YYYY quando aplicável
    if (filteredValues.DHENTREGA != null) {
      filteredValues.DHENTREGA = toBR(String(filteredValues.DHENTREGA));
    }
    if (filteredValues.DTLIMITE != null) {
      filteredValues.DTLIMITE = toBR(String(filteredValues.DTLIMITE));
    }

    const fields = Object.keys(filteredValues);
    const recordValues = {};
    fields.forEach((f, i) => {
      recordValues[String(i)] = filteredValues[f];
    });

    const payload = {
      serviceName: "DatasetSP.save",
      requestBody: {
        entityName: "ItemCotacao", // Entidade do Sankhya para TGFITC
        fields,
        records: [
          {
            pk: {
              NUMCOTACAO: Number(numcotacao),
              SEQITEMCOT: Number(seqitemcot),
            },
            values: recordValues,
          },
        ],
      },
    };

    const { data } = await axios.post(
      `${SANKHYA_URL}/mge/service.sbr?serviceName=DatasetSP.save&outputType=json`,
      payload,
      {
        headers: {
          "Content-Type": "application/json",
          Cookie: sess.jsessionid,
        },
        timeout: 60_000,
      }
    );

    if (data?.status === "1" || data?.responseBody) {
      return res.json({ sucesso: true, dados: data });
    }
    return res.status(500).json({ erro: "Sankhya não confirmou a gravação.", detalhes: data });
  } catch (e) {
    console.error("Erro /api/cotacao/atualizar-item:", e?.response?.data || e.message);
    return res.status(500).json({
      erro: "Erro ao atualizar item da cotação",
      detalhes: e?.response?.data || e.message,
    });
  }
});

// (Opcional) logout: invalida sessão em memória
app.post("/api/auth/logout", (req, res) => {
  const sess = getSessionFromAuthHeader(req);
  if (sess) {
    const auth = req.headers.authorization || "";
    const token = auth.startsWith("Bearer ") ? auth.slice(7) : null;
    try {
      const payload = jwt.verify(token, JWT_SECRET);
      if (payload?.jti) delete sessions[payload.jti];
    } catch {}
  }
  res.json({ ok: true });
});

// ======================== START ========================
app.listen(PORT, () => {
  console.log(`Servidor rodando em http://localhost:${PORT}`);
});
