import cors from 'cors';

export const corsMiddleware = cors({
  origin: ['https://app.vibeguard.dev'],
  credentials: true,
});
