# SafeGate — مدقق أمان الروابط

أداة فحص روابط ذكية تكتشف الروابط الضارة والتصيد الاحتيالي قبل أن تفتحها.

## المميزات

- فحص حقيقي للروابط (DNS, SSL, HTTP, redirects)
- كشف كلمات التصيد الاحتيالي والنطاقات المشبوهة
- تصميم زجاجي (Glassmorphism) بواجهة عربية
- يعمل بدون حفظ أي بيانات
- نسخة Client-side احتياطية في حال تعذر الاتصال بالسيرفر

## التقنيات

- **Frontend**: React + Vite
- **Backend**: Express.js (تطوير محلي) / Netlify Functions (إنتاج)
- **Package manager**: pnpm

## التشغيل

### متطلبات

- Node.js 18+
- pnpm

### تطوير محلي

شغل الخادم الخلفي (نافذة):

```bash
pnpm server
```

والواجهة (نافذة ثانية):

```bash
pnpm dev
```

وافتح `http://localhost:5173`.

### بناء

```bash
pnpm build
```

## النشر على Netlify

1. ارفع المشروع على GitHub
2. في Netlify: **Import from Git**
3. الإعدادات:
   - Build command: `pnpm build`
   - Publish directory: `dist`
4. Netlify يكتشف الـ Function تلقائياً من `netlify/functions`

### نشر عبر CLI

```bash
pnpm add -g netlify-cli
netlify deploy --prod --build
```

## البنية

```
safegate/
├── src/                 # واجهة React
│   ├── App.jsx          # المكون الرئيسي
│   ├── App.css          # التصميم الزجاجي
│   ├── index.css        # المتغيرات والخلفية
│   └── main.jsx         # نقطة الدخول
├── server/              # سيرفر Express (تطوير محلي)
│   ├── index.js         # نقاط API
│   └── checker.js       # منطق فحص الروابط
├── netlify/             # Netlify Functions (إنتاج)
│   └── functions/
│       └── check.mjs    # دالة الفحص كـ serverless
├── netlify.toml         # إعدادات Netlify
└── package.json
```

## الترخيص

MIT
