import bcrypt from 'bcrypt';
import crypto from 'crypto';
import jwt from 'jsonwebtoken';
import { handleDbError, pool } from '../config/db.js';
import { sendRecoveryPasswordEmail } from '../config/mailer.js';

function generateTemporaryPassword(length = 10) {
  return crypto
    .randomBytes(length)
    .toString('base64')
    .replace(/[^a-zA-Z0-9]/g, '')
    .slice(0, length);
}

// POST /api/auth/login — Inicia sesión, valida contraseña con Bcrypt y emite un JWT
export const login = async (req, res) => {
  try {
    const { email, password } = req.body;

    // Buscar usuario, nombre de su rol y su groomer_id (si es peluquero)
    const query = `
      SELECT u.user_id, u.first_name, u.last_name, u.email, u.password, u.status,
             r.name AS role_name, g.groomer_id
      FROM users u
      JOIN roles r ON u.role_id = r.role_id
      LEFT JOIN groomers g ON u.user_id = g.user_id
      WHERE u.email = $1
    `;
    const { rows } = await pool.query(query, [email]);
    const user = rows[0];

    if (!user || user.status !== 'Active') {
      return res.status(401).json({ message: 'Credenciales inválidas' });
    }

    const validPassword = await bcrypt.compare(password, user.password);
    if (!validPassword) {
      return res.status(401).json({ message: 'Credenciales inválidas' });
    }

    const token = jwt.sign(
      { user_id: user.user_id, role: user.role_name, groomer_id: user.groomer_id },
      process.env.JWT_SECRET,
      { expiresIn: '8h' }
    );

    return res.status(200).json({
      userId: user.user_id,
      firstName: user.first_name,
      lastName: user.last_name,
      email: user.email,
      role: user.role_name,
      groomerId: user.groomer_id,
      token,
    });
  } catch (error) {
    return handleDbError(res, error);
  }
};

// GET /api/auth/me — Devuelve el perfil del usuario autenticado usando su Token
export const getProfile = async (req, res) => {
  try {
    const query = `
      SELECT u.user_id, u.identification, u.first_name, u.last_name, u.email, u.status,
             r.name AS role, g.groomer_id, g.groomer_code, g.specialty, g.shift
      FROM users u
      JOIN roles r ON u.role_id = r.role_id
      LEFT JOIN groomers g ON u.user_id = g.user_id
      WHERE u.user_id = $1
    `;
    const { rows } = await pool.query(query, [req.user.user_id]);

    if (rows.length === 0) {
      return res.status(404).json({ message: 'Usuario no encontrado' });
    }

    return res.status(200).json(rows[0]);
  } catch (error) {
    return handleDbError(res, error);
  }
};

// POST /api/auth/recover-password — Valida email, genera nueva clave, actualiza en BD y envía correo
export const recoverPassword = async (req, res) => {
  try {
    const { email } = req.body;

    if (!email || typeof email !== 'string' || !email.trim()) {
      return res.status(400).json({ message: 'El correo electrónico es obligatorio' });
    }

    const normalizedEmail = email.trim().toLowerCase();

    const { rows } = await pool.query(
      'SELECT user_id, first_name, email, status FROM users WHERE LOWER(email) = $1',
      [normalizedEmail]
    );

    if (rows.length === 0) {
      return res.status(404).json({ message: 'No existe un usuario con ese correo electrónico' });
    }

    const user = rows[0];

    if (user.status !== 'Active') {
      return res.status(400).json({ message: 'El usuario no está activo' });
    }

    const newPassword = generateTemporaryPassword(10);
    const hashedPassword = await bcrypt.hash(newPassword, 10);

    await pool.query(
      'UPDATE users SET password = $1, updated_at = NOW() WHERE user_id = $2',
      [hashedPassword, user.user_id]
    );

    await sendRecoveryPasswordEmail({
      to: user.email,
      firstName: user.first_name,
      newPassword,
    });

    return res.status(200).json({
      message: 'Nueva contraseña generada y enviada al correo electrónico',
    });
  } catch (error) {
    if (error.code) {
      return handleDbError(res, error);
    }
    console.error('Error al enviar correo de recuperación:', error);
    return res.status(500).json({ message: 'Error al enviar el correo de recuperación' });
  }
};

// POST /api/auth/logout — Cierra la sesión del lado del cliente
export const logout = (_req, res) => {
  return res.status(200).json({ message: 'Sesión cerrada correctamente' });
};