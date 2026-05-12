import tls from 'node:tls';

const suspiciousTlds = ['.xyz', '.top', '.club', '.click', '.loan', '.work', '.date', '.men', '.gq', '.ml', '.cf', 'tk'];
const phishingKeywords = [
  'login', 'secure', 'verify', 'account', 'update', 'confirm',
  'bank', 'paypal', 'signin', 'password', 'credit', 'refund', 'wallet',
  'authenticate', 'suspend', 'blocked', 'limited'
];
const shorteners = ['bit.ly', 'tinyurl', 'shorturl', 'rb.gy', 't.co', 'short.link', 'shorturl.at', 'cutt.ly', 'ow.ly'];

export const handler = async (event) => {
  if (event.httpMethod !== 'POST') {
    return { statusCode: 405, body: 'Method not allowed' };
  }

  let body;
  try {
    body = JSON.parse(event.body);
  } catch {
    return { statusCode: 400, body: JSON.stringify({ status: 'error', message: 'Invalid JSON' }) };
  }

  const { url } = body;
  if (!url || typeof url !== 'string') {
    return { statusCode: 400, body: JSON.stringify({ status: 'error', message: 'URL is required' }) };
  }

  let normalized = url.trim();
  if (!/^https?:\/\//i.test(normalized)) {
    normalized = 'https://' + normalized;
  }

  try {
    new URL(normalized);
  } catch {
    return { statusCode: 400, body: JSON.stringify({ status: 'error', message: 'الرابط غير صالح' }) };
  }

  try {
    const result = await checkUrl(normalized);
    return {
      statusCode: 200,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(result)
    };
  } catch (err) {
    console.error('Check error:', err);
    return {
      statusCode: 500,
      body: JSON.stringify({ status: 'error', message: 'حدث خطأ أثناء الفحص' })
    };
  }
};

async function checkUrl(urlString) {
  const checks = [];
  let score = 0;

  const url = new URL(urlString);
  const host = url.hostname;
  const protocol = url.protocol;

  try {
    const resp = await fetch(urlString, {
      method: 'HEAD',
      redirect: 'manual',
      signal: AbortSignal.timeout(12000),
      headers: { 'User-Agent': 'SafeGate/1.0' }
    });

    if (resp.status >= 400) {
      score += 20;
      checks.push({ label: `الموقع يرجع خطأ (HTTP ${resp.status})`, severity: 'danger' });
    } else {
      checks.push({ label: `الموقع يستجيب (${resp.status})`, severity: 'safe' });
    }

    const location = resp.headers.get('location');
    if (location && resp.status >= 301 && resp.status <= 308) {
      try {
        const target = new URL(location, urlString);
        if (target.hostname !== host) {
          score += 15;
          checks.push({ label: `يعيد التوجيه إلى نطاق آخر: ${target.hostname}`, severity: 'suspicious' });
        }
      } catch { }
    }
  } catch (err) {
    const msg = err.message || '';
    if (msg.includes('ENOTFOUND') || msg.includes('EAI_AGAIN')) {
      score += 30;
      checks.push({ label: 'النطاق غير موجود على الإنترنت', severity: 'danger' });
    } else if (msg.includes('ECONNREFUSED') || msg.includes('ECONNRESET')) {
      score += 25;
      checks.push({ label: 'تم رفض الاتصال — الرابط غير نشط', severity: 'danger' });
    } else if (err.name === 'AbortError' || msg.includes('ETIMEDOUT')) {
      score += 15;
      checks.push({ label: 'الموقع لا يستجيب — بطيء جداً أو معطل', severity: 'suspicious' });
    } else if (msg.includes('CERT') || msg.includes('certificate')) {
      score += 20;
      checks.push({ label: 'شهادة SSL غير صالحة', severity: 'danger' });
    } else {
      score += 10;
      checks.push({ label: `تعذر الوصول للموقع`, severity: 'suspicious' });
    }
  }

  if (protocol === 'https:') {
    try {
      const cert = await getCert(host);
      const daysLeft = Math.floor((cert.validTo - Date.now()) / 86400000);
      if (daysLeft < 0) {
        score += 25;
        checks.push({ label: 'شهادة SSL منتهية الصلاحية', severity: 'danger' });
      } else if (daysLeft < 7) {
        score += 10;
        checks.push({ label: `شهادة SSL تنتهي قريباً (${daysLeft} يوم)`, severity: 'suspicious' });
      } else {
        checks.push({ label: `شهادة SSL سليمة — تنتهي بعد ${daysLeft} يوم`, severity: 'safe' });
      }
    } catch {
      score += 10;
      checks.push({ label: 'تعذر التحقق من شهادة SSL', severity: 'suspicious' });
    }
  } else {
    score += 20;
    checks.push({ label: 'اتصال غير مشفر (HTTP) — عرضة للاختراق', severity: 'danger' });
  }

  if (suspiciousTlds.some(t => host.endsWith(t))) {
    score += 25;
    checks.push({ label: `نطاق عالي الخطورة (${host.slice(host.lastIndexOf('.'))})`, severity: 'danger' });
  }

  const subdomainCount = host.split('.').length - 2;
  if (subdomainCount > 2) {
    score += 15;
    checks.push({ label: `نطاقات فرعية مفرطة (${subdomainCount}) — قد تكون مضللة`, severity: 'suspicious' });
  }

  const foundKeywords = phishingKeywords.filter(k =>
    host.includes(k) || url.pathname.toLowerCase().includes(k)
  );
  if (foundKeywords.length > 0) {
    score += foundKeywords.length * 10;
    checks.push({ label: `كلمات استدراج: ${foundKeywords.join('، ')}`, severity: 'danger' });
  }

  if (shorteners.some(s => host.includes(s))) {
    score += 20;
    checks.push({ label: 'رابط مختصر — يحجب الوجهة الحقيقية', severity: 'suspicious' });
  }

  if (host.includes('@')) {
    score += 25;
    checks.push({ label: 'علامة @ — نمط احتيال معروف', severity: 'danger' });
  }

  if (host.length > 50) {
    score += 10;
    checks.push({ label: 'اسم نطاق طويل بشكل غير طبيعي', severity: 'suspicious' });
  }

  const specialChars = (url.pathname.match(/%/g) || []).length;
  if (specialChars > 3) {
    score += 10;
    checks.push({ label: 'أحرف مشفرة بشكل مفرط', severity: 'suspicious' });
  }

  checks.push({ label: `النطاق: ${host}`, severity: 'info' });

  let status;
  if (score >= 40) status = 'danger';
  else if (score >= 20) status = 'suspicious';
  else status = 'safe';

  return { status, score, checks };
}

function getCert(host) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect(443, host, {
      servername: host,
      rejectUnauthorized: false
    });
    const timeout = setTimeout(() => {
      socket.destroy();
      reject(new Error('timeout'));
    }, 8000);

    socket.on('secureConnect', () => {
      clearTimeout(timeout);
      const cert = socket.getPeerCertificate();
      socket.end();
      if (cert && cert.valid_to) {
        resolve({ validTo: new Date(cert.valid_to) });
      } else {
        reject(new Error('no cert'));
      }
    });
    socket.on('error', (err) => {
      clearTimeout(timeout);
      reject(err);
    });
  });
}
