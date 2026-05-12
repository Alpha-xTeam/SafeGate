import express from 'express';
import cors from 'cors';
import { checkUrl } from './checker.js';

const app = express();
const PORT = process.env.PORT || 3001;

app.use(cors());
app.use(express.json());

app.post('/api/check', async (req, res) => {
  const { url } = req.body;

  if (!url || typeof url !== 'string') {
    return res.status(400).json({ status: 'error', message: 'يرجى إرسال رابط صحيح' });
  }

  let normalized = url.trim();
  if (!/^https?:\/\//i.test(normalized)) {
    normalized = 'https://' + normalized;
  }

  try {
    new URL(normalized);
  } catch {
    return res.status(400).json({ status: 'error', message: 'الرابط غير صالح' });
  }

  try {
    const result = await checkUrl(normalized);
    res.json(result);
  } catch (err) {
    console.error('Check error:', err);
    res.status(500).json({ status: 'error', message: 'حدث خطأ أثناء الفحص' });
  }
});

app.get('/api/health', (_req, res) => {
  res.json({ ok: true });
});

app.listen(PORT, () => {
  console.log(`SafeGate server running on http://localhost:${PORT}`);
});
