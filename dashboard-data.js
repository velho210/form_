const db = require('../db');

module.exports = async (req, res) => {
  const token = req.headers['authorization'];
  if (!token) return res.status(401).json({ error: 'Token ausente' });

  try {
    const [user] = await db.query('SELECT * FROM users WHERE auth_token = ?', [token]);
    if (!user) return res.status(401).json({ error: 'Token inválido' });

    res.json({ data: 'Seus dados privados estão aqui.' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Erro interno' });
  }
};