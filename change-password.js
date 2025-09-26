const bcrypt = require('bcrypt');
const db = require('../db');

module.exports = async (req, res) => {
  const { username, currentPassword, newPassword } = req.body;
  if (!username || !currentPassword || !newPassword) {
    return res.status(400).json({ error: 'Dados incompletos' });
  }

  try {
    const [user] = await db.query('SELECT * FROM users WHERE username = ?', [username]);
    if (!user) return res.status(404).json({ error: 'Usuário não encontrado' });

    const valid = await bcrypt.compare(currentPassword, user.password_hash);
    if (!valid) return res.status(401).json({ error: 'Senha atual incorreta' });

    const same = await bcrypt.compare(newPassword, user.password_hash);
    if (same) return res.status(400).json({ error: 'Nova senha não pode ser igual à atual' });

    const newHash = await bcrypt.hash(newPassword, 10);
    await db.query('UPDATE users SET password_hash=? WHERE username=?', [newHash, username]);
    res.json({ message: 'Senha alterada com sucesso' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Erro interno' });
  }
};