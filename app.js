const express = require('express');
const mysql = require('mysql2/promise');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');

// 1. Configuração do Banco de Dados
const conn = mysql.createPool({
  database: 'oficina_db',
  user: 'root',
  password: '',
  host: 'localhost'
});

// 2. Inicialização e Configuração do Express
const APP = express();
APP.use(express.static('public'));
APP.use(express.json());
APP.use(express.urlencoded({ extended: true }));
APP.set('view engine', 'ejs');
APP.set('views', './views');

// 3. Configuração da Sessão com tempo de expiração de 30 minutos (RF_01)
APP.use(session({
  secret: 'chave_secreta_oficina_2026',
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 30 * 60 * 1000 }
}));

APP.use((req, res, next) => {
  if (req.session && req.session.usuario) {
    res.locals.sessaoRestanteMs = req.session.cookie.expires
      ? Math.max(0, new Date(req.session.cookie.expires).getTime() - Date.now())
      : (req.session.cookie.maxAge || 30 * 60 * 1000);
  } else {
    res.locals.sessaoRestanteMs = null;
  }
  next();
});

// 4. Funções de Criptografia AES-256 para o CPF (RF_03)
const ALGORITHM = 'aes-256-cbc';
const CHAVE = crypto.scryptSync('chave_secreta_oficina_2026', 'salt', 32);

function criptografarCPF(cpf) {
  if (!cpf) return '';
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv(ALGORITHM, CHAVE, iv);
  let encrypted = cipher.update(cpf, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  return iv.toString('hex') + ':' + encrypted;
}

function descriptografarCPF(encryptedCPF) {
  if (!encryptedCPF || typeof encryptedCPF !== 'string') return '';
  if (!encryptedCPF.includes(':')) return encryptedCPF;

  try {
    const [ivHex, encrypted] = encryptedCPF.split(':');
    const iv = Buffer.from(ivHex, 'hex');
    const decipher = crypto.createDecipheriv(ALGORITHM, CHAVE, iv);
    let decrypted = decipher.update(encrypted, 'hex', 'utf8');
    decrypted += decipher.final('utf8');
    return decrypted;
  } catch (err) {
    console.error('Erro ao descriptografar CPF:', err);
    return encryptedCPF;
  }
}

// 5. Middleware de Autenticação
function verificarLogin(req, res, next) {
  if (!req.session.usuario) {
    return res.redirect('/login');
  }
  next();
}

//=======================================
// AUTENTICAÇÃO E TELA PRINCIPAL (RF_01 a RF_05)
//=======================================
APP.get('/login', (req, res) => {
  res.render('login.ejs', { erro: null, sucesso: null });
});

APP.post('/login', async (req, res) => {
  const { email, senha } = req.body;
  try {
    const [rows] = await conn.query('SELECT * FROM usuario WHERE email = ?', [email]);

    if (rows.length === 0) {
      return res.render('login.ejs', {
        erro: 'E-mail não encontrado no sistema.',
        sucesso: null
      });
    }

    if (!bcrypt.compareSync(senha, rows[0].senha)) {
      return res.render('login.ejs', {
        erro: 'Senha incorreta. Tente novamente.',
        sucesso: null
      });
    }

    req.session.usuario = {
      id: rows[0].id_usuario,
      nome: rows[0].nome
    };
    res.redirect('/');
  } catch (err) {
    console.error('ERRO NO LOGIN:', err);
    res.render('login.ejs', { erro: 'Erro interno ao autenticar.', sucesso: null });
  }
});

APP.post('/cadastrar', async (req, res) => {
  const { nome, email, senha } = req.body;
  try {
    const senhaHash = bcrypt.hashSync(senha, 10);
    await conn.query(
      'INSERT INTO usuario (nome, email, senha) VALUES (?, ?, ?)',
      [nome, email, senhaHash]
    );
    res.render('login.ejs', {
      erro: null,
      sucesso: 'Usuário cadastrado com sucesso! Faça login.'
    });
  } catch (err) {
    console.log('ERRO NO CADASTRO:', err);
    res.render('login.ejs', {
      erro: 'E-mail já cadastrado ou erro ao salvar.',
      sucesso: null
    });
  }
});

APP.get('/logout', (req, res) => {
  req.session.destroy(() => {
    res.redirect('/login');
  });
});

APP.get('/', verificarLogin, (req, res) => {
  res.render('home.ejs', { usuario: req.session.usuario, paginaAtiva: 'home' });
});

//=======================================
// MÓDULO DE CLIENTES (RF_06 a RF_09)
//=======================================
APP.get('/clientes', (req, res) => res.redirect('/cliente/lista'));
APP.get('/clientes/lista', (req, res) => res.redirect('/cliente/lista'));

APP.get('/cliente/lista', verificarLogin, async (req, res) => {
  try {
    const busca = req.query.busca || '';
    const cmd = busca
      ? 'SELECT * FROM cliente WHERE nome LIKE ? OR email LIKE ?'
      : 'SELECT * FROM cliente';
    const params = busca ? [`%${busca}%`, `%${busca}%`] : [];
    const [rows] = await conn.query(cmd, params);

    const dados = rows.map(cliente => ({
      id_cliente: cliente.id_cliente,
      nome: cliente.nome,
      cpf: descriptografarCPF(cliente.CPF ?? cliente.cpf),
      telefone: cliente.telefone,
      email: cliente.email
    }));

    res.render('clientes/lista.ejs', {
      dados,
      busca,
      usuario: req.session.usuario,
      paginaAtiva: 'clientes'
    });
  } catch (err) {
    console.error('ERRO NA LISTA DE CLIENTES:', err);
    res.status(500).send('Erro ao carregar clientes: ' + err.message);
  }
});

APP.get('/cliente/criar', verificarLogin, (req, res) => {
  res.render('clientes/criar.ejs', {
    usuario: req.session.usuario,
    paginaAtiva: 'clientes'
  });
});

APP.post('/cliente/criar', verificarLogin, async (req, res) => {
  try {
    const { nome, cpf, telefone, email } = req.body;
    const cpfCriptografado = criptografarCPF(cpf);
    await conn.query(
      'INSERT INTO cliente (nome, CPF, telefone, email) VALUES (?, ?, ?, ?)',
      [nome, cpfCriptografado, telefone, email]
    );
    res.redirect('/cliente/lista');
  } catch (err) {
    console.error('ERRO AO CRIAR CLIENTE:', err);
    res.status(500).send('Erro ao cadastrar cliente (verifique se o CPF já existe): ' + err.message);
  }
});

APP.get('/cliente/editar/:id', verificarLogin, async (req, res) => {
  try {
    const [rows] = await conn.query('SELECT * FROM cliente WHERE id_cliente = ?', [req.params.id]);
    if (rows.length === 0) return res.redirect('/cliente/lista');

    const raw = rows[0];
    const dado = {
      id_cliente: raw.id_cliente,
      nome: raw.nome,
      cpf: descriptografarCPF(raw.CPF ?? raw.cpf),
      telefone: raw.telefone,
      email: raw.email
    };
    res.render('clientes/editar.ejs', {
      dado,
      usuario: req.session.usuario,
      paginaAtiva: 'clientes'
    });
  } catch (err) {
    console.error('ERRO AO ABRIR EDIÇÃO DE CLIENTE:', err);
    res.status(500).send('Erro ao carregar cliente: ' + err.message);
  }
});

APP.post('/cliente/editar', verificarLogin, async (req, res) => {
  try {
    const { id, nome, cpf, telefone, email } = req.body;
    const cpfCriptografado = criptografarCPF(cpf);
    await conn.query(
      'UPDATE cliente SET nome = ?, CPF = ?, telefone = ?, email = ? WHERE id_cliente = ?',
      [nome, cpfCriptografado, telefone, email, id]
    );
    res.redirect('/cliente/lista');
  } catch (err) {
    console.error('ERRO AO EDITAR CLIENTE:', err);
    res.status(500).send('Erro ao atualizar cliente: ' + err.message);
  }
});

APP.get('/cliente/apagar/:id', verificarLogin, async (req, res) => {
  try {
    const [rows] = await conn.query('SELECT * FROM cliente WHERE id_cliente = ?', [req.params.id]);
    if (rows.length === 0) return res.redirect('/cliente/lista');

    res.render('clientes/apagar.ejs', {
      dado: rows[0],
      usuario: req.session.usuario,
      paginaAtiva: 'clientes'
    });
  } catch (err) {
    console.error('ERRO AO ABRIR EXCLUSÃO DE CLIENTE:', err);
    res.status(500).send('Erro ao carregar cliente: ' + err.message);
  }
});

APP.post('/cliente/apagar', verificarLogin, async (req, res) => {
  try {
    await conn.query('DELETE FROM cliente WHERE id_cliente = ?', [req.body.id]);
    res.redirect('/cliente/lista');
  } catch (err) {
    console.error('ERRO AO APAGAR CLIENTE:', err);
    res.status(500).send('Não é possível excluir cliente que possui veículos cadastrados.');
  }
});

//=======================================
// MÓDULO DE VEÍCULOS (RF_10 e RF_11)
//=======================================
APP.get('/veiculos', (req, res) => res.redirect('/veiculo/lista'));
APP.get('/veiculos/lista', (req, res) => res.redirect('/veiculo/lista'));

APP.get('/veiculo/lista', verificarLogin, async (req, res) => {
  try {
    const busca = req.query.busca || '';
    const cmd = busca
      ? `SELECT v.*, c.nome AS nome_cliente 
         FROM veiculo v 
         INNER JOIN cliente c ON v.id_cliente = c.id_cliente 
         WHERE v.placa LIKE ? OR v.modelo LIKE ? OR v.marca LIKE ? OR c.nome LIKE ?`
      : `SELECT v.*, c.nome AS nome_cliente 
         FROM veiculo v 
         INNER JOIN cliente c ON v.id_cliente = c.id_cliente`;
    const params = busca ? [`%${busca}%`, `%${busca}%`, `%${busca}%`, `%${busca}%`] : [];
    const [dados] = await conn.query(cmd, params);

    res.render('veiculos/listar.ejs', {
      dados,
      busca,
      usuario: req.session.usuario,
      paginaAtiva: 'veiculos'
    });
  } catch (err) {
    console.error('ERRO NA LISTA DE VEÍCULOS:', err);
    res.status(500).send('Erro ao carregar veículos: ' + err.message);
  }
});

APP.get('/veiculo/criar', verificarLogin, async (req, res) => {
  try {
    const [clientes] = await conn.query('SELECT id_cliente, nome FROM cliente ORDER BY nome');
    res.render('veiculos/criar.ejs', {
      clientes,
      usuario: req.session.usuario,
      paginaAtiva: 'veiculos'
    });
  } catch (err) {
    console.error('ERRO AO ABRIR FORMULÁRIO DE VEÍCULO:', err);
    res.status(500).send('Erro ao carregar clientes: ' + err.message);
  }
});

APP.post('/veiculo/criar', verificarLogin, async (req, res) => {
  try {
    const { placa, id_cliente, marca, modelo, ano } = req.body;
    await conn.query(
      'INSERT INTO veiculo (placa, id_cliente, marca, modelo, ano) VALUES (?, ?, ?, ?, ?)',
      [placa.toUpperCase(), id_cliente, marca, modelo, ano]
    );
    res.redirect('/veiculo/lista');
  } catch (err) {
    console.error('ERRO AO CRIAR VEÍCULO:', err);
    res.status(500).send('Erro ao cadastrar veículo (verifique se a placa já existe): ' + err.message);
  }
});

APP.get('/veiculo/editar/:id', verificarLogin, async (req, res) => {
  try {
    const [rows] = await conn.query('SELECT * FROM veiculo WHERE id_veiculo = ?', [req.params.id]);
    if (rows.length === 0) return res.redirect('/veiculo/lista');

    const [clientes] = await conn.query('SELECT id_cliente, nome FROM cliente ORDER BY nome');
    res.render('veiculos/editar.ejs', {
      dado: rows[0],
      clientes,
      usuario: req.session.usuario,
      paginaAtiva: 'veiculos'
    });
  } catch (err) {
    console.error('ERRO AO ABRIR EDIÇÃO DE VEÍCULO:', err);
    res.status(500).send('Erro ao carregar veículo: ' + err.message);
  }
});

APP.post('/veiculo/editar', verificarLogin, async (req, res) => {
  try {
    const { id, placa, id_cliente, marca, modelo, ano } = req.body;
    await conn.query(
      'UPDATE veiculo SET placa = ?, id_cliente = ?, marca = ?, modelo = ?, ano = ? WHERE id_veiculo = ?',
      [placa.toUpperCase(), id_cliente, marca, modelo, ano, id]
    );
    res.redirect('/veiculo/lista');
  } catch (err) {
    console.error('ERRO AO EDITAR VEÍCULO:', err);
    res.status(500).send('Erro ao atualizar veículo: ' + err.message);
  }
});

APP.get('/veiculo/apagar/:id', verificarLogin, async (req, res) => {
  try {
    const [rows] = await conn.query(
      `SELECT v.*, c.nome AS nome_cliente 
       FROM veiculo v 
       INNER JOIN cliente c ON v.id_cliente = c.id_cliente 
       WHERE v.id_veiculo = ?`,
      [req.params.id]
    );
    if (rows.length === 0) return res.redirect('/veiculo/lista');

    res.render('veiculos/apagar.ejs', {
      dado: rows[0],
      usuario: req.session.usuario,
      paginaAtiva: 'veiculos'
    });
  } catch (err) {
    console.error('ERRO AO ABRIR EXCLUSÃO DE VEÍCULO:', err);
    res.status(500).send('Erro ao carregar veículo: ' + err.message);
  }
});

APP.post('/veiculo/apagar', verificarLogin, async (req, res) => {
  try {
    await conn.query('DELETE FROM veiculo WHERE id_veiculo = ?', [req.body.id]);
    res.redirect('/veiculo/lista');
  } catch (err) {
    console.error('ERRO AO APAGAR VEÍCULO:', err);
    res.status(500).send('Não é possível excluir veículo que possui agendamentos vinculados.');
  }
});

//=======================================
// MÓDULO DE AGENDAMENTOS (RF_12 a RF_14)
//=======================================
APP.get('/agendamentos', (req, res) => res.redirect('/agendamento/lista'));
APP.get('/agendamentos/lista', (req, res) => res.redirect('/agendamento/lista'));

APP.get('/agendamento/lista', verificarLogin, async (req, res) => {
  try {
    const busca = req.query.busca || '';
    const cmd = busca
      ? `SELECT a.*, v.placa, v.marca, v.modelo, c.nome AS nome_cliente 
         FROM agendamento a 
         INNER JOIN veiculo v ON a.id_veiculo = v.id_veiculo 
         INNER JOIN cliente c ON v.id_cliente = c.id_cliente 
         WHERE a.servico LIKE ? OR v.placa LIKE ? OR c.nome LIKE ?
         ORDER BY a.data_agendamento ASC`
      : `SELECT a.*, v.placa, v.marca, v.modelo, c.nome AS nome_cliente 
         FROM agendamento a 
         INNER JOIN veiculo v ON a.id_veiculo = v.id_veiculo 
         INNER JOIN cliente c ON v.id_cliente = c.id_cliente 
         ORDER BY a.data_agendamento ASC`;
    const params = busca ? [`%${busca}%`, `%${busca}%`, `%${busca}%`] : [];
    const [dados] = await conn.query(cmd, params);

    res.render('agendamentos/lista.ejs', {
      dados,
      busca,
      usuario: req.session.usuario,
      paginaAtiva: 'agendamentos'
    });
  } catch (err) {
    console.error('ERRO NA LISTA DE AGENDAMENTOS:', err);
    res.status(500).send('Erro ao carregar agendamentos: ' + err.message);
  }
});

APP.get('/agendamento/criar', verificarLogin, async (req, res) => {
  try {
    const [veiculos] = await conn.query(
      `SELECT v.id_veiculo, v.placa, v.marca, v.modelo, c.nome AS nome_cliente 
       FROM veiculo v 
       INNER JOIN cliente c ON v.id_cliente = c.id_cliente 
       ORDER BY c.nome`
    );
    res.render('agendamentos/criar.ejs', {
      veiculos,
      usuario: req.session.usuario,
      paginaAtiva: 'agendamentos'
    });
  } catch (err) {
    console.error('ERRO AO ABRIR FORMULÁRIO DE AGENDAMENTO:', err);
    res.status(500).send('Erro ao carregar veículos: ' + err.message);
  }
});

APP.post('/agendamento/criar', verificarLogin, async (req, res) => {
  try {
    const { id_veiculo, servico, data, hora } = req.body;
    const dataAgendamento = `${data} ${hora}:00`;
    await conn.query(
      'INSERT INTO agendamento (data_agendamento, servico, id_veiculo) VALUES (?, ?, ?)',
      [dataAgendamento, servico, id_veiculo]
    );
    res.redirect('/agendamento/lista');
  } catch (err) {
    console.error('ERRO AO CRIAR AGENDAMENTO:', err);
    res.status(500).send('Erro ao cadastrar agendamento: ' + err.message);
  }
});

APP.get('/agendamento/editar/:id', verificarLogin, async (req, res) => {
  try {
    const [rows] = await conn.query(
      `SELECT a.*, v.placa, v.marca, v.modelo, c.nome AS nome_cliente 
       FROM agendamento a 
       INNER JOIN veiculo v ON a.id_veiculo = v.id_veiculo 
       INNER JOIN cliente c ON v.id_cliente = c.id_cliente 
       WHERE a.id_agendamento = ?`,
      [req.params.id]
    );
    if (rows.length === 0) return res.redirect('/agendamento/lista');

    const raw = rows[0];
    const dt = new Date(raw.data_agendamento);
    const ano = dt.getFullYear();
    const mes = String(dt.getMonth() + 1).padStart(2, '0');
    const dia = String(dt.getDate()).padStart(2, '0');
    const horas = String(dt.getHours()).padStart(2, '0');
    const minutos = String(dt.getMinutes()).padStart(2, '0');

    const dado = {
      ...raw,
      data: `${ano}-${mes}-${dia}`,
      hora: `${horas}:${minutos}`
    };

    const [veiculos] = await conn.query(
      `SELECT v.id_veiculo, v.placa, v.marca, v.modelo, c.nome AS nome_cliente 
       FROM veiculo v 
       INNER JOIN cliente c ON v.id_cliente = c.id_cliente 
       ORDER BY c.nome`
    );

    res.render('agendamentos/editar.ejs', {
      dado,
      veiculos,
      usuario: req.session.usuario,
      paginaAtiva: 'agendamentos'
    });
  } catch (err) {
    console.error('ERRO AO ABRIR EDIÇÃO DE AGENDAMENTO:', err);
    res.status(500).send('Erro ao carregar agendamento: ' + err.message);
  }
});

APP.post('/agendamento/editar', verificarLogin, async (req, res) => {
  try {
    const { id, id_veiculo, servico, data, hora } = req.body;
    const dataAgendamento = `${data} ${hora}:00`;
    await conn.query(
      'UPDATE agendamento SET data_agendamento = ?, servico = ?, id_veiculo = ? WHERE id_agendamento = ?',
      [dataAgendamento, servico, id_veiculo, id]
    );
    res.redirect('/agendamento/lista');
  } catch (err) {
    console.error('ERRO AO EDITAR AGENDAMENTO:', err);
    res.status(500).send('Erro ao atualizar agendamento: ' + err.message);
  }
});

APP.get('/agendamento/apagar/:id', verificarLogin, async (req, res) => {
  try {
    const [rows] = await conn.query(
      `SELECT a.*, v.placa, v.marca, v.modelo, c.nome AS nome_cliente 
       FROM agendamento a 
       INNER JOIN veiculo v ON a.id_veiculo = v.id_veiculo 
       INNER JOIN cliente c ON v.id_cliente = c.id_cliente 
       WHERE a.id_agendamento = ?`,
      [req.params.id]
    );
    if (rows.length === 0) return res.redirect('/agendamento/lista');

    res.render('agendamentos/apagar.ejs', {
      dado: rows[0],
      usuario: req.session.usuario,
      paginaAtiva: 'agendamentos'
    });
  } catch (err) {
    console.error('ERRO AO ABRIR EXCLUSÃO DE AGENDAMENTO:', err);
    res.status(500).send('Erro ao carregar agendamento: ' + err.message);
  }
});

APP.post('/agendamento/apagar', verificarLogin, async (req, res) => {
  try {
    await conn.query('DELETE FROM agendamento WHERE id_agendamento = ?', [req.body.id]);
    res.redirect('/agendamento/lista');
  } catch (err) {
    console.error('ERRO AO APAGAR AGENDAMENTO:', err);
    res.status(500).send('Erro ao apagar agendamento: ' + err.message);
  }
});

//=======================================
// INICIALIZAÇÃO DO SERVIDOR
//=======================================
APP.listen(3000, () => {
  console.log('Servidor rodando em http://localhost:3000');
});