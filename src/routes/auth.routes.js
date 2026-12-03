import { Router } from 'express';
import { getProfile, login, recoverPassword } from '../controllers/auth.controller.js';
import { verifyToken } from '../middlewares/auth.js';
import { validateBody } from '../middlewares/validate.js';
import { loginSchema, recoverPasswordSchema } from '../schemas/auth.schema.js';

const router = Router();

router.post('/login', validateBody(loginSchema), login);

router.get('/me', verifyToken, getProfile);
router.post('/recover-password', validateBody(recoverPasswordSchema), recoverPassword);

export default router;