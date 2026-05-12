import tls from 'node:tls';

const suspiciousTlds = ['.xyz', '.top', '.club', '.click', '.loan', '.work', '.date', '.men', '.gq', '.ml', '.cf', 'tk'];
const phishingKeywords = [
  'login', 'secure', 'verify', 'account', 'update', 'confirm',
  'bank', 'paypal', 'signin', 'password', 'credit', 'refund', 'wallet',
  'authenticate', 'suspend', 'blocked', 'limited'
];
const shorteners = ['bit.ly', 'tinyurl', 'shorturl', 'rb.gy', 't.co', 'short.link', 'shorturl.at', 'cutt.ly', 'ow.ly'];

export async function checkUrl(urlString) {
  const checks = [];
  let score = 0;

  let url;
  try {
    url = new URL(urlString);
  } catch {
    return { status: 'error', message: 'Invalid URL' };
  }

  const host = url.hostname;
  const protocol = url.protocol;

  let httpOk = false;
  try {
    const resp = await fetch(urlString, {
      method: 'HEAD',
      redirect: 'manual',
      signal: AbortSignal.timeout(10000),
      headers: { 'User-Agent': 'SafeGate/1.0' }
    });

    httpOk = true;

    if (resp.status >= 400) {
      score += 20;
      checks.push({ label: `Server returns error (HTTP ${resp.status})`, severity: 'danger' });
    } else {
      checks.push({ label: `Server responds (${resp.status})`, severity: 'safe' });
    }

    const location = resp.headers.get('location');
    if (location && resp.status >= 301 && resp.status <= 308) {
      try {
        const target = new URL(location, urlString);
        if (target.hostname !== host) {
          score += 15;
          checks.push({ label: `Redirects to another domain: ${target.hostname}`, severity: 'suspicious' });
        }
      } catch { }
    }
  } catch (err) {
    const msg = err.message || '';
    if (msg.includes('ENOTFOUND') || msg.includes('EAI_AGAIN')) {
      score += 30;
      checks.push({ label: 'Domain not found on the internet', severity: 'danger' });
    } else if (msg.includes('ECONNREFUSED') || msg.includes('ECONNRESET')) {
      score += 25;
      checks.push({ label: 'Connection refused — link is inactive', severity: 'danger' });
    } else if (err.name === 'AbortError' || msg.includes('ETIMEDOUT')) {
      score += 15;
      checks.push({ label: 'Server not responding — too slow or down', severity: 'suspicious' });
    } else if (msg.includes('CERT') || msg.includes('certificate')) {
      score += 20;
      checks.push({ label: 'Invalid or untrusted SSL certificate', severity: 'danger' });
    } else {
      score += 10;
      checks.push({ label: `Could not reach the server (${err.cause?.code || err.name || 'error'})`, severity: 'suspicious' });
    }
  }

  if (protocol === 'https:' && httpOk) {
    try {
      const cert = await getCert(host);
      const daysLeft = Math.floor((cert.validTo - Date.now()) / 86400000);
      if (daysLeft < 0) {
        score += 25;
        checks.push({ label: 'SSL certificate expired', severity: 'danger' });
      } else if (daysLeft < 7) {
        score += 10;
        checks.push({ label: `SSL certificate expires soon (${daysLeft} days)`, severity: 'suspicious' });
      } else {
        checks.push({ label: `SSL certificate valid — expires in ${daysLeft} days`, severity: 'safe' });
      }
    } catch {
      score += 10;
      checks.push({ label: 'Could not verify SSL certificate', severity: 'suspicious' });
    }
  } else if (protocol === 'https:' && !httpOk) {
    checks.push({ label: 'SSL not verified (server unreachable)', severity: 'info' });
  } else if (protocol !== 'https:') {
    score += 20;
    checks.push({ label: 'Unencrypted connection (HTTP) — vulnerable to attacks', severity: 'danger' });
  }

  if (suspiciousTlds.some(t => host.endsWith(t))) {
    score += 25;
    checks.push({ label: `High-risk domain (${host.slice(host.lastIndexOf('.'))})`, severity: 'danger' });
  }

  const subdomainCount = host.split('.').length - 2;
  if (subdomainCount > 2) {
    score += 15;
    checks.push({ label: `Excessive subdomains (${subdomainCount}) — potentially misleading`, severity: 'suspicious' });
  }

  const foundKeywords = phishingKeywords.filter(k =>
    host.includes(k) || url.pathname.toLowerCase().includes(k)
  );
  if (foundKeywords.length > 0) {
    score += foundKeywords.length * 10;
    checks.push({ label: `Phishing keywords: ${foundKeywords.join(', ')}`, severity: 'danger' });
  }

  if (shorteners.some(s => host.includes(s))) {
    score += 20;
    checks.push({ label: 'Shortened URL — hides the real destination', severity: 'suspicious' });
  }

  if (host.includes('@')) {
    score += 25;
    checks.push({ label: '@ symbol in URL — known phishing technique', severity: 'danger' });
  }

  if (host.length > 50) {
    score += 10;
    checks.push({ label: 'Unusually long domain name', severity: 'suspicious' });
  }

  const specialChars = (url.pathname.match(/%/g) || []).length;
  if (specialChars > 3) {
    score += 10;
    checks.push({ label: 'Excessive encoded characters in URL', severity: 'suspicious' });
  }

  return finalize(score, checks, host);
}

function finalize(score, checks, host) {
  checks.push({ label: `Domain: ${host || 'unknown'}`, severity: 'info' });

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
