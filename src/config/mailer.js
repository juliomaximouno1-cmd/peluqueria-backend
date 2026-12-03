import nodemailer from 'nodemailer';
import dotenv from 'dotenv';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// Fuerza a leer el .env en la raíz del backend (igual que en db.js)
dotenv.config({ path: path.resolve(__dirname, '../../.env'), override: true });

const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: Number(process.env.SMTP_PORT) || 587,
  secure: process.env.SMTP_SECURE === 'true', // true para puerto 465, false para 587
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS,
  },
});

export async function sendRecoveryPasswordEmail({ to, firstName, newPassword }) {
  const appName = process.env.APP_NAME || 'Peluquería Mascotas';

  return transporter.sendMail({
    from: `"${appName}" <${process.env.SMTP_USER}>`,
    to,
    subject: `Recuperación de contraseña - ${appName}`,
    text: `Hola ${firstName || 'usuario'}, tu nueva contraseña temporal es: ${newPassword}. Te recomendamos cambiarla al iniciar sesión.`,
    html: `
      <div style="font-family: Arial, sans-serif; line-height: 1.5;">
        <h2>Recuperación de contraseña</h2>
        <p>Hola <strong>${firstName || 'usuario'}</strong>,</p>
        <p>Se ha generado una nueva contraseña para tu cuenta:</p>
        <p style="font-size: 18px; font-weight: bold; letter-spacing: 1px;">${newPassword}</p>
        <p>Por seguridad, inicia sesión y cámbiala desde tu perfil.</p>
      </div>
    `,
  });
}