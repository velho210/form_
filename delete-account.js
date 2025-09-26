const bcrypt = require('bcrypt');
const db = require('../db');

module.exports = async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.status(400).json({ error: 'Dados incompletos' });
  }

  try {
    const [user] = await db.query('SELECT * FROM users WHERE username = ?', [username]);
    if (!user) return res.status(404).json({ error: 'Usuário não encontrado' });

    const valid = await bcrypt.compare(password, user.password_hash);
    if (!valid) return res.status(401).json({ error: 'Senha incorreta' });

    await db.query('DELETE FROM users WHERE username=?', [username]);
    res.json({ message: 'Conta deletada com sucesso' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Erro interno' });
  }
};