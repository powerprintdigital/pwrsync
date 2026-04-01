require('dotenv').config();

const express = require('express');
const path = require('path');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();

/* =========================================================
   DATABASE
========================================================= */

const pool = process.env.DATABASE_URL
  ? new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: { rejectUnauthorized: false },
    })
  : new Pool({
      host: process.env.DB_HOST,
      port: Number(process.env.DB_PORT),
      user: process.env.DB_USER,
      password: process.env.DB_PASSWORD,
      database: process.env.DB_NAME,
    });

app.use(express.json({ limit: '25mb' }));
app.use(express.urlencoded({ extended: true, limit: '25mb' }));
app.use(express.static(path.join(__dirname, 'public')));

app.get('/', (req, res) => {
  res.redirect('/login.html');
});

/* =========================================================
   AUTH
========================================================= */

function gerarToken(user) {
  return jwt.sign(
    {
      id: user.id,
      name: user.name,
      email: user.email,
    },
    process.env.JWT_SECRET,
    { expiresIn: '7d' }
  );
}

function autenticar(req, res, next) {
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Token não enviado.' });
  }

  const token = authHeader.replace('Bearer ', '');

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    req.user = decoded;
    next();
  } catch (error) {
    return res.status(401).json({ error: 'Token inválido ou expirado.' });
  }
}

/* =========================================================
   LOGIN / REGISTER
========================================================= */

app.post('/api/register', async (req, res) => {
  try {
    const { name, email, password } = req.body;

    if (!name || !email || !password) {
      return res.status(400).json({ error: 'Preencha nome, email e senha.' });
    }

    const emailLimpo = email.trim().toLowerCase();

    const existingUser = await pool.query(
      'SELECT id FROM users WHERE email = $1',
      [emailLimpo]
    );

    if (existingUser.rows.length > 0) {
      return res.status(409).json({ error: 'Este email já está cadastrado.' });
    }

    const passwordHash = await bcrypt.hash(password, 10);

    const result = await pool.query(
      `INSERT INTO users (name, email, password_hash)
       VALUES ($1, $2, $3)
       RETURNING id, name, email`,
      [name.trim(), emailLimpo, passwordHash]
    );

    return res.status(201).json({
      message: 'Conta criada com sucesso.',
      user: result.rows[0],
    });
  } catch (error) {
    console.error('Erro no cadastro:', error);
    return res.status(500).json({ error: 'Erro ao cadastrar usuário.' });
  }
});

app.post('/api/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ error: 'Informe email e senha.' });
    }

    const emailLimpo = email.trim().toLowerCase();

    const result = await pool.query(
      'SELECT id, name, email, password_hash FROM users WHERE email = $1',
      [emailLimpo]
    );

    if (result.rows.length === 0) {
      return res.status(401).json({ error: 'Email ou senha inválidos.' });
    }

    const user = result.rows[0];
    const senhaCorreta = await bcrypt.compare(password, user.password_hash);

    if (!senhaCorreta) {
      return res.status(401).json({ error: 'Email ou senha inválidos.' });
    }

    const token = gerarToken(user);

    return res.json({
      message: 'Login realizado com sucesso.',
      token,
      user: {
        id: user.id,
        name: user.name,
        email: user.email,
      },
    });
  } catch (error) {
    console.error('Erro no login:', error);
    return res.status(500).json({ error: 'Erro ao fazer login.' });
  }
});

/* =========================================================
   NOTES
========================================================= */

app.get('/api/notes', autenticar, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, content, created_at
       FROM notes
       WHERE user_id = $1
       ORDER BY id DESC`,
      [req.user.id]
    );

    return res.json(result.rows);
  } catch (error) {
    console.error('Erro ao buscar notas:', error);
    return res.status(500).json({ error: 'Erro ao buscar notas.' });
  }
});

app.post('/api/notes', autenticar, async (req, res) => {
  try {
    const { content } = req.body;

    if (!content || !content.trim()) {
      return res.status(400).json({ error: 'Digite uma anotação.' });
    }

    const result = await pool.query(
      `INSERT INTO notes (user_id, content)
       VALUES ($1, $2)
       RETURNING id, content, created_at`,
      [req.user.id, content.trim()]
    );

    return res.status(201).json(result.rows[0]);
  } catch (error) {
    console.error('Erro ao salvar anotação:', error);
    return res.status(500).json({ error: 'Erro ao salvar anotação.' });
  }
});

app.delete('/api/notes/:id', autenticar, async (req, res) => {
  try {
    const noteId = Number(req.params.id);

    const result = await pool.query(
      `DELETE FROM notes
       WHERE id = $1 AND user_id = $2
       RETURNING id`,
      [noteId, req.user.id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'Anotação não encontrada.' });
    }

    return res.json({ message: 'Anotação apagada com sucesso.' });
  } catch (error) {
    console.error('Erro ao apagar anotação:', error);
    return res.status(500).json({ error: 'Erro ao apagar anotação.' });
  }
});

/* =========================================================
   HELPERS IMPRESSÃO
========================================================= */

function materialDashboardKey(material) {
  const m = String(material || '').trim();

  if (m === 'Ads. Promo') return 'promo';
  if (m === 'Ads. Ritrama') return 'ritrama';
  if (m === 'Ads. Perfurado') return 'perfurado';
  if (m.startsWith('Lona 440g')) return 'lona440';

  return null;
}

function emptyDashboardTotals() {
  return {
    promo: 0,
    ritrama: 0,
    perfurado: 0,
    lona440: 0,
  };
}

function parsePositiveNumber(value, fallback = 0) {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

/* =========================================================
   IMPRESSÃO - CLIENTES
========================================================= */

app.get('/api/impressao/clientes', autenticar, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, nome, tipo, created_at
       FROM impressao_clientes
       WHERE user_id = $1
       ORDER BY LOWER(nome) ASC`,
      [req.user.id]
    );

    return res.json(result.rows);
  } catch (error) {
    console.error('Erro ao buscar clientes da impressão:', error);
    return res.status(500).json({ error: 'Erro ao buscar clientes.' });
  }
});

app.post('/api/impressao/clientes', autenticar, async (req, res) => {
  try {
    const { nome, tipo } = req.body;

    if (!nome || !nome.trim()) {
      return res.status(400).json({ error: 'Informe o nome do cliente.' });
    }

    const nomeLimpo = nome.trim();
    const tipoLimpo =
      (tipo || 'final').trim().toLowerCase() === 'terceirizado'
        ? 'terceirizado'
        : 'final';

    const existing = await pool.query(
      `SELECT id, nome, tipo
       FROM impressao_clientes
       WHERE user_id = $1
         AND LOWER(nome) = LOWER($2)
       LIMIT 1`,
      [req.user.id, nomeLimpo]
    );

    if (existing.rows.length > 0) {
      return res.status(409).json({ error: 'Este cliente já está cadastrado.' });
    }

    const result = await pool.query(
      `INSERT INTO impressao_clientes (user_id, nome, tipo)
       VALUES ($1, $2, $3)
       RETURNING id, nome, tipo, created_at`,
      [req.user.id, nomeLimpo, tipoLimpo]
    );

    return res.status(201).json(result.rows[0]);
  } catch (error) {
    console.error('Erro ao cadastrar cliente da impressão:', error);
    return res.status(500).json({ error: 'Erro ao cadastrar cliente.' });
  }
});

/* =========================================================
   IMPRESSÃO - DEMANDAS
========================================================= */

app.get('/api/impressao/demandas', autenticar, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT
         id,
         cliente,
         cliente_tipo,
         material,
         acabamento,
         qtd,
         tam,
         area_m2,
         data_entrega,
         info,
         img,
         urgente,
         reimp,
         concluido,
         concluida,
         impresso_em,
         created_at,
         updated_at
       FROM impressao_demandas
       WHERE user_id = $1
         AND concluida = FALSE
       ORDER BY data_entrega ASC, id DESC`,
      [req.user.id]
    );

    return res.json(result.rows);
  } catch (error) {
    console.error('Erro ao buscar demandas da impressão:', error);
    return res.status(500).json({ error: 'Erro ao buscar demandas.' });
  }
});

app.post('/api/impressao/demandas', autenticar, async (req, res) => {
  try {
    const {
      cliente,
      cliente_tipo,
      material,
      acabamento,
      qtd,
      tam,
      area_m2,
      data_entrega,
      info,
      img,
      urgente,
      reimp,
    } = req.body;

    if (!cliente || !material || !acabamento || !qtd || !tam || !data_entrega) {
      return res.status(400).json({ error: 'Preencha todos os campos obrigatórios.' });
    }

    const qtdLimpa = parsePositiveNumber(qtd, 1);
    const areaLimpa = Number(area_m2 || 0) || 0;

    const result = await pool.query(
      `INSERT INTO impressao_demandas (
         user_id,
         cliente,
         cliente_tipo,
         material,
         acabamento,
         qtd,
         tam,
         area_m2,
         data_entrega,
         info,
         img,
         urgente,
         reimp,
         concluido,
         concluida
       )
       VALUES (
         $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 0, FALSE
       )
       RETURNING *`,
      [
        req.user.id,
        String(cliente).trim(),
        String(cliente_tipo || 'final').trim(),
        String(material).trim(),
        String(acabamento).trim(),
        qtdLimpa,
        String(tam).trim(),
        areaLimpa,
        data_entrega,
        info || '',
        img || '',
        !!urgente,
        !!reimp,
      ]
    );

    return res.status(201).json(result.rows[0]);
  } catch (error) {
    console.error('Erro ao cadastrar demanda:', error);
    return res.status(500).json({ error: 'Erro ao cadastrar demanda.' });
  }
});

app.put('/api/impressao/demandas/:id', autenticar, async (req, res) => {
  try {
    const id = Number(req.params.id);

    const existing = await pool.query(
      `SELECT id, concluido
       FROM impressao_demandas
       WHERE id = $1 AND user_id = $2`,
      [id, req.user.id]
    );

    if (existing.rows.length === 0) {
      return res.status(404).json({ error: 'Demanda não encontrada.' });
    }

    const {
      cliente,
      cliente_tipo,
      material,
      acabamento,
      qtd,
      tam,
      area_m2,
      data_entrega,
      info,
      img,
      urgente,
      reimp,
    } = req.body;

    if (!cliente || !material || !acabamento || !qtd || !tam || !data_entrega) {
      return res.status(400).json({ error: 'Preencha todos os campos obrigatórios.' });
    }

    const qtdLimpa = parsePositiveNumber(qtd, 1);
    const areaLimpa = Number(area_m2 || 0) || 0;
    const concluidoAtual = Number(existing.rows[0].concluido || 0);
    const concluidoAjustado = Math.min(concluidoAtual, qtdLimpa);

    const result = await pool.query(
      `UPDATE impressao_demandas
       SET
         cliente = $1,
         cliente_tipo = $2,
         material = $3,
         acabamento = $4,
         qtd = $5,
         tam = $6,
         area_m2 = $7,
         data_entrega = $8,
         info = $9,
         img = $10,
         urgente = $11,
         reimp = $12,
         concluido = $13,
         updated_at = CURRENT_TIMESTAMP
       WHERE id = $14
         AND user_id = $15
       RETURNING *`,
      [
        String(cliente).trim(),
        String(cliente_tipo || 'final').trim(),
        String(material).trim(),
        String(acabamento).trim(),
        qtdLimpa,
        String(tam).trim(),
        areaLimpa,
        data_entrega,
        info || '',
        img || '',
        !!urgente,
        !!reimp,
        concluidoAjustado,
        id,
        req.user.id,
      ]
    );

    return res.json(result.rows[0]);
  } catch (error) {
    console.error('Erro ao atualizar demanda:', error);
    return res.status(500).json({ error: 'Erro ao atualizar demanda.' });
  }
});

app.delete('/api/impressao/demandas/:id', autenticar, async (req, res) => {
  try {
    const id = Number(req.params.id);

    const result = await pool.query(
      `DELETE FROM impressao_demandas
       WHERE id = $1
         AND user_id = $2
       RETURNING id`,
      [id, req.user.id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'Demanda não encontrada.' });
    }

    return res.json({ message: 'Demanda excluída com sucesso.' });
  } catch (error) {
    console.error('Erro ao excluir demanda:', error);
    return res.status(500).json({ error: 'Erro ao excluir demanda.' });
  }
});

app.patch('/api/impressao/demandas/:id/progresso', autenticar, async (req, res) => {
  try {
    const id = Number(req.params.id);
    const add = parsePositiveNumber(req.body.add, 0);

    if (!add) {
      return res.status(400).json({ error: 'Informe uma quantidade válida.' });
    }

    const existing = await pool.query(
      `SELECT id, qtd, concluido, concluida
       FROM impressao_demandas
       WHERE id = $1
         AND user_id = $2`,
      [id, req.user.id]
    );

    if (existing.rows.length === 0) {
      return res.status(404).json({ error: 'Demanda não encontrada.' });
    }

    const item = existing.rows[0];

    if (item.concluida) {
      return res.status(400).json({ error: 'Esta demanda já foi concluída.' });
    }

    const qtd = Number(item.qtd || 1);
    const concluidoAtual = Number(item.concluido || 0);
    const novoConcluido = Math.min(qtd, concluidoAtual + add);

    const result = await pool.query(
      `UPDATE impressao_demandas
       SET
         concluido = $1,
         updated_at = CURRENT_TIMESTAMP
       WHERE id = $2
         AND user_id = $3
       RETURNING *`,
      [novoConcluido, id, req.user.id]
    );

    return res.json(result.rows[0]);
  } catch (error) {
    console.error('Erro ao atualizar progresso da demanda:', error);
    return res.status(500).json({ error: 'Erro ao atualizar progresso.' });
  }
});

app.post('/api/impressao/demandas/:id/concluir', autenticar, async (req, res) => {
  try {
    const id = Number(req.params.id);

    const existing = await pool.query(
      `SELECT id, qtd, concluido, concluida
       FROM impressao_demandas
       WHERE id = $1
         AND user_id = $2`,
      [id, req.user.id]
    );

    if (existing.rows.length === 0) {
      return res.status(404).json({ error: 'Demanda não encontrada.' });
    }

    const item = existing.rows[0];

    if (item.concluida) {
      return res.status(400).json({ error: 'Esta demanda já foi concluída.' });
    }

    const qtd = Number(item.qtd || 1);
    let concluido = Number(item.concluido || 0);

    if (qtd === 1 && concluido < 1) {
      concluido = 1;
    }

    if (qtd > 1 && concluido < qtd) {
      return res.status(400).json({
        error: `Registre os concluídos antes de finalizar. Concluído: ${concluido}/${qtd}`,
      });
    }

    const result = await pool.query(
      `UPDATE impressao_demandas
       SET
         concluido = $1,
         concluida = TRUE,
         impresso_em = CURRENT_TIMESTAMP,
         updated_at = CURRENT_TIMESTAMP
       WHERE id = $2
         AND user_id = $3
       RETURNING *`,
      [qtd, id, req.user.id]
    );

    return res.json(result.rows[0]);
  } catch (error) {
    console.error('Erro ao concluir demanda:', error);
    return res.status(500).json({ error: 'Erro ao concluir demanda.' });
  }
});

/* =========================================================
   IMPRESSÃO - DASHBOARD / TICKER
========================================================= */

app.get('/api/impressao/dashboard', autenticar, async (req, res) => {
  try {
    const concluidasMes = await pool.query(
      `SELECT material, area_m2, qtd
       FROM impressao_demandas
       WHERE user_id = $1
         AND concluida = TRUE
         AND impresso_em >= date_trunc('month', CURRENT_TIMESTAMP)
         AND impresso_em < (date_trunc('month', CURRENT_TIMESTAMP) + interval '1 month')`,
      [req.user.id]
    );

    const concluidasHoje = await pool.query(
      `SELECT material, area_m2, qtd
       FROM impressao_demandas
       WHERE user_id = $1
         AND concluida = TRUE
         AND DATE(impresso_em) = CURRENT_DATE`,
      [req.user.id]
    );

    const perdasMes = await pool.query(
      `SELECT COALESCE(SUM(area_m2_perdida), 0) AS total
       FROM impressao_perdas
       WHERE user_id = $1
         AND created_at >= date_trunc('month', CURRENT_TIMESTAMP)
         AND created_at < (date_trunc('month', CURRENT_TIMESTAMP) + interval '1 month')`,
      [req.user.id]
    );

    const perdasHoje = await pool.query(
      `SELECT COALESCE(SUM(area_m2_perdida), 0) AS total
       FROM impressao_perdas
       WHERE user_id = $1
         AND DATE(created_at) = CURRENT_DATE`,
      [req.user.id]
    );

    const totaisMes = emptyDashboardTotals();
    const totaisHoje = emptyDashboardTotals();

    concluidasMes.rows.forEach(row => {
      const key = materialDashboardKey(row.material);
      if (!key) return;
      totaisMes[key] += Number(row.area_m2 || 0) * Number(row.qtd || 1);
    });

    concluidasHoje.rows.forEach(row => {
      const key = materialDashboardKey(row.material);
      if (!key) return;
      totaisHoje[key] += Number(row.area_m2 || 0) * Number(row.qtd || 1);
    });

    return res.json({
      totais_mes: totaisMes,
      totais_hoje: totaisHoje,
      perdas_mes: Number(perdasMes.rows[0]?.total || 0),
      perdas_hoje: Number(perdasHoje.rows[0]?.total || 0),
    });
  } catch (error) {
    console.error('Erro ao buscar dashboard da impressão:', error);
    return res.status(500).json({ error: 'Erro ao buscar dashboard.' });
  }
});

/* =========================================================
   IMPRESSÃO - CONCLUÍDOS
========================================================= */

app.get('/api/impressao/concluidos', autenticar, async (req, res) => {
  try {
    const { start, end, cliente } = req.query;

    let sql = `
      SELECT
        id,
        cliente,
        cliente_tipo,
        material,
        acabamento,
        qtd,
        tam,
        area_m2,
        data_entrega,
        info,
        img,
        urgente,
        reimp,
        concluido,
        concluida,
        impresso_em,
        created_at,
        updated_at
      FROM impressao_demandas
      WHERE user_id = $1
        AND concluida = TRUE
    `;
    const params = [req.user.id];
    let paramIndex = 2;

    if (start) {
      sql += ` AND DATE(impresso_em) >= $${paramIndex}`;
      params.push(start);
      paramIndex++;
    }

    if (end) {
      sql += ` AND DATE(impresso_em) <= $${paramIndex}`;
      params.push(end);
      paramIndex++;
    }

    if (cliente && String(cliente).trim()) {
      sql += ` AND LOWER(cliente) LIKE LOWER($${paramIndex})`;
      params.push(`%${String(cliente).trim()}%`);
      paramIndex++;
    }

    sql += ` ORDER BY impresso_em DESC, id DESC`;

    const result = await pool.query(sql, params);
    return res.json(result.rows);
  } catch (error) {
    console.error('Erro ao buscar concluídos da impressão:', error);
    return res.status(500).json({ error: 'Erro ao buscar concluídos.' });
  }
});

/* =========================================================
   IMPRESSÃO - PERDAS
========================================================= */

app.post('/api/impressao/perdas', autenticar, async (req, res) => {
  try {
    const {
      material,
      quantidade,
      largura_m,
      altura_m,
      area_m2_perdida,
      motivo,
      motivo_raw,
      observacao,
    } = req.body;

    if (!material || !quantidade || !largura_m || !altura_m || !area_m2_perdida || !motivo) {
      return res.status(400).json({ error: 'Preencha os campos obrigatórios da perda.' });
    }

    const result = await pool.query(
      `INSERT INTO impressao_perdas (
         user_id,
         material,
         quantidade,
         largura_m,
         altura_m,
         area_m2_perdida,
         motivo,
         motivo_raw,
         observacao
       )
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
       RETURNING *`,
      [
        req.user.id,
        String(material).trim(),
        Number(quantidade || 1),
        Number(largura_m || 0),
        Number(altura_m || 0),
        Number(area_m2_perdida || 0),
        String(motivo).trim(),
        motivo_raw || '',
        observacao || '',
      ]
    );

    return res.status(201).json(result.rows[0]);
  } catch (error) {
    console.error('Erro ao registrar perda:', error);
    return res.status(500).json({ error: 'Erro ao registrar perda.' });
  }
});

/* =========================================================
   CRIAÇÃO AUTOMÁTICA DAS TABELAS
========================================================= */

async function criarTabelas() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      name VARCHAR(255) NOT NULL,
      email VARCHAR(255) UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS notes (
      id SERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      content TEXT NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS impressao_clientes (
      id SERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      nome VARCHAR(255) NOT NULL,
      tipo VARCHAR(50) NOT NULL DEFAULT 'final',
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
  `);

  await pool.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS idx_impressao_clientes_user_nome_lower
    ON impressao_clientes (user_id, LOWER(nome));
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS impressao_demandas (
      id SERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      cliente VARCHAR(255) NOT NULL,
      cliente_tipo VARCHAR(50) NOT NULL DEFAULT 'final',
      material VARCHAR(255) NOT NULL,
      acabamento VARCHAR(255) NOT NULL,
      qtd INTEGER NOT NULL DEFAULT 1,
      tam VARCHAR(255) NOT NULL,
      area_m2 NUMERIC(12,4) NOT NULL DEFAULT 0,
      data_entrega DATE NOT NULL,
      info TEXT DEFAULT '',
      img TEXT DEFAULT '',
      urgente BOOLEAN NOT NULL DEFAULT FALSE,
      reimp BOOLEAN NOT NULL DEFAULT FALSE,
      concluido INTEGER NOT NULL DEFAULT 0,
      concluida BOOLEAN NOT NULL DEFAULT FALSE,
      impresso_em TIMESTAMP NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS impressao_perdas (
      id SERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      material VARCHAR(255) NOT NULL,
      quantidade INTEGER NOT NULL DEFAULT 1,
      largura_m NUMERIC(12,4) NOT NULL DEFAULT 0,
      altura_m NUMERIC(12,4) NOT NULL DEFAULT 0,
      area_m2_perdida NUMERIC(12,4) NOT NULL DEFAULT 0,
      motivo VARCHAR(255) NOT NULL,
      motivo_raw TEXT DEFAULT '',
      observacao TEXT DEFAULT '',
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
  `);

  console.log('Tabelas verificadas/criadas com sucesso.');
}

/* =========================================================
   START
========================================================= */

async function iniciarServidor() {
  try {
    await criarTabelas();

    app.listen(process.env.PORT || 3000, () => {
      console.log(`Servidor rodando na porta ${process.env.PORT || 3000}`);
    });
  } catch (error) {
    console.error('Erro ao iniciar servidor:', error);
    process.exit(1);
  }
}

iniciarServidor();