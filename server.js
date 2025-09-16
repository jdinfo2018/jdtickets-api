// ARQUIVO server.js COMPLETO (com filtro de tickets por cliente)

require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt =require('jsonwebtoken');
const { Pool } = require('pg');
const auth = require('./auth');
const multer = require('multer');
const path = require('path');
const { cpf, cnpj } = require('cpf-cnpj-validator');

const app = express();
const port = 3001;

app.use(express.json());
app.use(cors());

const storage = multer.diskStorage({
  destination: function (req, file, cb) { cb(null, '/var/www/uploads/ticket_attachments/'); },
  filename: function (req, file, cb) { cb(null, Date.now() + path.extname(file.originalname)); }
});
const upload = multer({ storage: storage });

app.use('/uploads/ticket_attachments', express.static('/var/www/uploads/ticket_attachments'));

const pool = new Pool({ user: process.env.DB_USER, host: process.env.DB_HOST, database: process.env.DB_DATABASE, password: process.env.DB_PASSWORD, port: process.env.DB_PORT });

// --- ROTAS PÚBLICAS E AUTH ---
app.get('/', (req, res) => res.json({ message: 'API JD-Tickets no ar!' }));
app.post('/api/register', async (req, res) => {
    const { client_id, name, email, phone, password } = req.body;
    if (!email || !password || !name || !client_id) { return res.status(400).json({ error: 'Todos os campos são obrigatórios para o registro.' }); }
    try {
        const salt = await bcrypt.genSalt(10);
        const hashedPassword = await bcrypt.hash(password, salt);
        const sql = `INSERT INTO contacts (client_id, name, email, phone, password) VALUES ($1, $2, $3, $4, $5) RETURNING id, name, email;`;
        const params = [client_id, name, email, phone, hashedPassword];
        const newContact = await pool.query(sql, params);
        res.status(201).json(newContact.rows[0]);
    } catch (err) {
        if (err.code === '23505') { return res.status(409).json({ error: 'O email fornecido já está em uso.' }); }
        console.error('Erro no registro:', err);
        res.status(500).json({ error: 'Erro interno do servidor' });
    }
});
app.post('/api/login', async (req, res) => {
    const { email, password } = req.body;
    if (!email || !password) { return res.status(400).json({ error: 'Email e senha são obrigatórios.' }); }
    try {
        const result = await pool.query("SELECT * FROM contacts WHERE email = $1", [email]);
        if (result.rows.length === 0) { return res.status(401).json({ error: 'Credenciais inválidas' }); }
        const user = result.rows[0];
        if (!user.password) { return res.status(401).json({ error: 'Credenciais inválidas' }); }
        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) { return res.status(401).json({ error: 'Credenciais inválidas' }); }
        const payload = { user: { id: user.id } };
        const secret = process.env.JWT_SECRET || 'um_segredo_padrao_para_desenvolvimento';
        const token = jwt.sign(payload, secret, { expiresIn: '1h' });
        res.json({ token });
    } catch (err) {
        console.error('Erro no login:', err);
        res.status(500).json({ error: 'Erro interno do servidor' });
    }
});
app.get('/api/auth/me', auth, async (req, res) => {
    try {
        const user = await pool.query("SELECT id, name, email FROM contacts WHERE id = $1", [req.user.id]);
        res.json(user.rows[0]);
    } catch (err) {
        console.error(err.message);
        res.status(500).send('Erro no Servidor');
    }
});

// --- DASHBOARD ENDPOINT ---
app.get('/api/dashboard/stats', auth, async (req, res) => {
    try {
        const loggedInUserId = req.user.id;
        const openTicketsResult = await pool.query("SELECT COUNT(*) FROM tickets WHERE status = 'Aberto'");
        const openTicketsCount = parseInt(openTicketsResult.rows[0].count);
        const myTicketsResult = await pool.query("SELECT COUNT(*) FROM tickets WHERE assignee_id = $1", [loggedInUserId]);
        const myTicketsCount = parseInt(myTicketsResult.rows[0].count);
        res.json({ openTickets: openTicketsCount, myTickets: myTicketsCount });
    } catch (err) {
        console.error('Erro ao buscar estatísticas do dashboard:', err);
        res.status(500).json({ error: 'Erro interno do servidor' });
    }
});

// --- CLIENTS CRUD ---
app.post('/api/clients', auth, async (req, res) => {
    const { client_type, name, document, address, general_email, general_phone, contracted_products, requester_name, requester_email } = req.body;
    if (!client_type || !name || !document) { return res.status(400).json({ error: 'Tipo, nome e documento são obrigatórios.' }); }
    if (client_type === 'PF' && !cpf.isValid(document)) { return res.status(400).json({ error: 'CPF inválido.' }); }
    if (client_type === 'PJ' && !cnpj.isValid(document)) { return res.status(400).json({ error: 'CNPJ inválido.' }); }
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        const clientSql = `INSERT INTO clients (client_type, name, document, address, general_email, general_phone, contracted_products) VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING *;`;
        const clientParams = [client_type, name, document, address, general_email, general_phone, contracted_products || []];
        const newClientResult = await client.query(clientSql, clientParams);
        const newClient = newClientResult.rows[0];
        if (client_type === 'PJ' && requester_name && requester_email) {
            const contactSql = `INSERT INTO contacts (client_id, name, email) VALUES ($1, $2, $3) RETURNING *;`;
            await client.query(contactSql, [newClient.id, requester_name, requester_email]);
        }
        if (client_type === 'PF') {
            const contactSql = `INSERT INTO contacts (client_id, name, email, phone) VALUES ($1, $2, $3, $4) RETURNING *;`;
            await client.query(contactSql, [newClient.id, newClient.name, newClient.general_email, newClient.general_phone]);
        }
        await client.query('COMMIT');
        res.status(201).json(newClient);
    } catch (err) {
        await client.query('ROLLBACK');
        if (err.code === '23505') { return res.status(409).json({ error: 'Este CPF/CNPJ já está cadastrado.' }); }
        console.error('Erro no POST /api/clients:', err);
        res.status(500).json({ error: 'Erro interno do servidor' });
    } finally {
        client.release();
    }
});
app.get('/api/clients', auth, async (req, res) => { try { const allClients = await pool.query("SELECT * FROM clients ORDER BY name ASC"); res.json(allClients.rows); } catch (err) { console.error('Erro no GET /api/clients:', err); res.status(500).json({ error: 'Erro interno do servidor' }); } });
app.get('/api/clients/:id', auth, async (req, res) => { const { id } = req.params; try { const result = await pool.query("SELECT * FROM clients WHERE id = $1", [id]); if (result.rows.length === 0) { return res.status(404).json({ error: 'Cliente não encontrado' }); } res.json(result.rows[0]); } catch (err) { console.error(`Erro no GET /api/clients/${id}:`, err); res.status(500).json({ error: 'Erro interno do servidor' }); } });
app.put('/api/clients/:id', auth, async (req, res) => { const { id } = req.params; const { name, document, address, general_email, general_phone } = req.body; if (!name) { return res.status(400).json({ error: 'O campo nome é obrigatório.' }); } try { const sql = `UPDATE clients SET name = $1, document = $2, address = $3, general_email = $4, general_phone = $5, updated_at = NOW() WHERE id = $6 RETURNING *;`; const params = [name, document, address, general_email, general_phone, id]; const updatedClient = await pool.query(sql, params); if (updatedClient.rows.length === 0) { return res.status(404).json({ error: 'Cliente não encontrado para atualização.' }); } res.json(updatedClient.rows[0]); } catch (err) { console.error(`Erro no PUT /api/clients/${id}:`, err); res.status(500).json({ error: 'Erro interno do servidor' }); } });
app.delete('/api/clients/:id', auth, async (req, res) => { const { id } = req.params; try { const result = await pool.query("DELETE FROM clients WHERE id = $1 RETURNING *;", [id]); if (result.rows.length === 0) { return res.status(404).json({ error: 'Cliente não encontrado para deleção.' }); } res.status(200).json({ message: 'Cliente deletado com sucesso.', deletedClient: result.rows[0] }); } catch (err) { if (err.code === '23503') { return res.status(409).json({ error: 'Não é possível deletar: cliente possui dados associados.' }); } console.error(`Erro no DELETE /api/clients/${id}:`, err); res.status(500).json({ error: 'Erro interno do servidor' }); } });

// --- CONTACTS ROUTES ---
app.get('/api/clients/:clientId/contacts', auth, async (req, res) => { const { clientId } = req.params; try { const sql = 'SELECT id, name, email, phone FROM contacts WHERE client_id = $1 ORDER BY name ASC'; const contacts = await pool.query(sql, [clientId]); res.json(contacts.rows); } catch (err) { console.error(`Erro ao buscar contatos para o cliente ${clientId}:`, err); res.status(500).json({ error: 'Erro interno do servidor' }); } });
app.get('/api/contacts', auth, async (req, res) => { try { const allContacts = await pool.query('SELECT id, name FROM contacts ORDER BY name ASC'); res.json(allContacts.rows); } catch (err) { console.error('Erro ao buscar todos os contatos:', err); res.status(500).json({ error: 'Erro interno do servidor' }); } });

// --- ASSETS CRUD ---
app.get('/api/assets', auth, async (req, res) => { try { let sql = "SELECT * FROM assets"; const params = []; if (req.query.client_id) { sql += " WHERE client_id = $1"; params.push(req.query.client_id); } sql += " ORDER BY asset_name ASC"; const allAssets = await pool.query(sql, params); res.json(allAssets.rows); } catch (err) { console.error('Erro ao buscar ativos:', err); res.status(500).json({ error: 'Erro interno do servidor' }); } });
app.get('/api/assets/:id', auth, async (req, res) => { const { id } = req.params; try { const result = await pool.query("SELECT * FROM assets WHERE id = $1", [id]); if (result.rows.length === 0) { return res.status(404).json({ error: 'Ativo não encontrado' }); } res.json(result.rows[0]); } catch (err) { console.error(`Erro ao buscar ativo ${id}:`, err); res.status(500).json({ error: 'Erro interno do servidor' }); } });

// --- TICKETS CRUD ---
app.post('/api/tickets', auth, upload.single('attachment'), async (req, res) => { const { contact_id, asset_id, title, description, priority } = req.body; if (!contact_id || !title) { return res.status(400).json({ error: 'ID do contato e título são obrigatórios.' }); } const client = await pool.connect(); try { await client.query('BEGIN'); const ticketSql = `INSERT INTO tickets (contact_id, asset_id, title, description, priority, assignee_id) VALUES ($1, $2, $3, $4, $5, $1) RETURNING *;`; const ticketParams = [contact_id, asset_id || null, title, description, priority || 'Média', contact_id]; const newTicketResult = await client.query(ticketSql, ticketParams); const newTicket = newTicketResult.rows[0]; if (req.file) { const { originalname, path: filePath, mimetype } = req.file; const attachmentSql = `INSERT INTO ticket_attachments (ticket_id, file_name, file_path, mime_type) VALUES ($1, $2, $3, $4);`; await client.query(attachmentSql, [newTicket.id, originalname, filePath, mimetype]); } await client.query('COMMIT'); res.status(201).json(newTicket); } catch (err) { await client.query('ROLLBACK'); if (err.code === '23503') { return res.status(404).json({ error: 'O ID do contato ou do ativo fornecido não existe.' }); } console.error('Erro ao inserir ticket:', err); res.status(500).json({ error: 'Erro interno do servidor' }); } finally { client.release(); } });
app.get('/api/tickets', auth, async (req, res) => {
    try {
        // CORREÇÃO: Esta query agora precisa de um JOIN para conseguir filtrar por client_id
        let sql = `
            SELECT t.id, t.title, t.status, t.priority, t.contact_id, t.asset_id 
            FROM tickets t
            JOIN contacts c ON t.contact_id = c.id
        `;
        const params = [];
        let whereClauses = [];

        if (req.query.assignee === 'me') {
            whereClauses.push(`t.assignee_id = $${params.length + 1}`);
            params.push(req.user.id);
        }
        if (req.query.client_id) {
            whereClauses.push(`c.client_id = $${params.length + 1}`);
            params.push(req.query.client_id);
        }

        if (whereClauses.length > 0) {
            sql += " WHERE " + whereClauses.join(" AND ");
        }

        sql += " ORDER BY t.created_at DESC";
        const allTickets = await pool.query(sql, params);
        res.json(allTickets.rows);
    } catch (err) {
        console.error('Erro ao buscar tickets:', err);
        res.status(500).json({ error: 'Erro interno do servidor' });
    }
});
app.get('/api/tickets/:id', auth, async (req, res) => { const { id } = req.params; try { const ticketSql = ` SELECT t.*, c.name as contact_name, c.email as contact_email, cl.name as client_name, a.asset_name, a.serial_number FROM tickets t LEFT JOIN contacts c ON t.contact_id = c.id LEFT JOIN clients cl ON c.client_id = cl.id LEFT JOIN assets a ON t.asset_id = a.id WHERE t.id = $1; `; const result = await pool.query(ticketSql, [id]); if (result.rows.length === 0) { return res.status(404).json({ error: 'Ticket não encontrado' }); } const ticket = result.rows[0]; const attachmentsResult = await pool.query(`SELECT * FROM ticket_attachments WHERE ticket_id = $1`, [id]); ticket.attachments = attachmentsResult.rows; res.json(ticket); } catch (err) { console.error(`Erro ao buscar ticket ${id}:`, err); res.status(500).json({ error: 'Erro interno do servidor' }); } });
app.put('/api/tickets/:id', auth, async (req, res) => { const { id } = req.params; const { title, description, status, priority, asset_id, contact_id, assignee_id } = req.body; if (!title || !status || !contact_id) { return res.status(400).json({ error: 'Título, status e contato são obrigatórios.' }); } try { const sql = ` UPDATE tickets SET title = $1, description = $2, status = $3, priority = $4, asset_id = $5, contact_id = $6, assignee_id = $7, updated_at = NOW() WHERE id = $8 RETURNING *; `; const params = [title, description, status, priority, asset_id || null, contact_id, assignee_id || null, id]; const updatedTicket = await pool.query(sql, params); if (updatedTicket.rows.length === 0) { return res.status(404).json({ error: 'Ticket não encontrado para atualização.' }); } res.json(updatedTicket.rows[0]); } catch (err) { console.error(`Erro ao atualizar ticket ${id}:`, err); res.status(500).json({ error: 'Erro interno do servidor' }); } });
app.delete('/api/tickets/:id', auth, async (req, res) => { const { id } = req.params; try { const result = await pool.query('DELETE FROM tickets WHERE id = $1 RETURNING *;', [id]); if (result.rows.length === 0) { return res.status(404).json({ error: 'Ticket não encontrado para deleção.' }); } res.status(200).json({ message: 'Ticket deletado com sucesso.', deletedTicket: result.rows[0] }); } catch (err) { console.error(`Erro ao deletar ticket ${id}:`, err); res.status(500).json({ error: 'Erro interno do servidor' }); } });

// --- TICKET UPDATES ---
app.get('/api/tickets/:ticketId/updates', auth, async (req, res) => { const { ticketId } = req.params; try { const updatesSql = `SELECT tu.*, c.name as contact_name FROM ticket_updates tu JOIN contacts c ON tu.contact_id = c.id WHERE tu.ticket_id = $1 ORDER BY tu.created_at ASC;`; const updatesResult = await pool.query(updatesSql, [ticketId]); const updates = updatesResult.rows; for (let update of updates) { const attachmentsSql = `SELECT * FROM ticket_update_attachments WHERE ticket_update_id = $1`; const attachmentsResult = await pool.query(attachmentsSql, [update.id]); update.attachments = attachmentsResult.rows; } res.json(updates); } catch (err) { console.error(`Erro ao buscar atualizações do ticket ${ticketId}:`, err); res.status(500).json({ error: 'Erro interno do servidor' }); } });
app.post('/api/tickets/:ticketId/updates', auth, upload.single('attachment'), async (req, res) => { const { ticketId } = req.params; const { content, update_type } = req.body; const contact_id = req.user.id; if (!content || !update_type) { return res.status(400).json({ error: 'Conteúdo e tipo da atualização são obrigatórios.' }); } const client = await pool.connect(); try { await client.query('BEGIN'); const updateSql = `INSERT INTO ticket_updates (ticket_id, contact_id, content, update_type) VALUES ($1, $2, $3, $4) RETURNING *;`; const updateParams = [ticketId, contact_id, content, update_type]; const newUpdateResult = await client.query(updateSql, updateParams); const newUpdate = newUpdateResult.rows[0]; if (req.file) { const { originalname, path: filePath, mimetype } = req.file; const attachmentSql = `INSERT INTO ticket_update_attachments (ticket_update_id, file_name, file_path, mime_type) VALUES ($1, $2, $3, $4);`; const attachmentParams = [newUpdate.id, originalname, filePath, mimetype]; await client.query(attachmentSql, attachmentParams); } await client.query('COMMIT'); res.status(201).json(newUpdate); } catch (err) { await client.query('ROLLBACK'); console.error(`Erro ao criar atualização no ticket ${ticketId}:`, err); res.status(500).json({ error: 'Erro interno do servidor' }); } finally { client.release(); } });

// Inicia o servidor
app.listen(port, () => {
  console.log(`Servidor rodando na porta ${port}`);
});
