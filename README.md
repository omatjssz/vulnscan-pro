# VulnScan Pro

أداة فحص ثغرات ويب احترافية بـ5 مراحل، مكتوبة بـ Python 3 (stdlib فقط، بدون أي تبعيات).

> للأغراض: تختبر أصولك أو أصول لديك تفويض لاختبارها.

## المراحل الخمس

1. **الاستطلاع (Recon)** - DNS، IP، بورتات شائعة، تقنيات، كوكيز، robots/sitemap/security.txt، WAF، وضع هيدرات الأمان.
2. **الاكتشاف (Discovery)** - زحف BFS، استخراج الفورم/البارامترات/ملفات JS، استخراج endpoints من JS، فحص مسارات حساسة.
3. **الفحص (Scanning)** - رؤوس الأمان، الكوكيز، طرق HTTP، CORS، TLS/SSL، تسريب معلومات، directory listing، CSRF، open redirect، انعكاسات.
4. **كشف الثغرات (Vulnerability Detection)** - SQLi (error-based)، Path Traversal/LFI، XSS، SSTI، Command Injection (time-based)، Host Header Injection.
5. **التقرير (Reporting)** - تقرير كامل بصيغ TXT + JSON + Markdown، مرتب حسب الشدة، مع أدلة وإصلاح وretest.

## التشغيل

```bash
python3 vulnscan.py https://example.com
# أو تفاعليًا (يسألك عن الرابط)
python3 vulnscan.py
```

## خيارات

```bash
python3 vulnscan.py --help

python3 vulnscan.py https://example.com -o results -t 20 --timeout 15 --depth 3 \
  --rps 20 --cookie "session=abc" -H "Authorization: Bearer xxx" -k
```

| الخيار | الوصف |
|---|---|
| `-o, --outdir` | مجلد التقارير (افتراضي `scan_results`) |
| `-t, --threads` | عدد الخيوط |
| `--timeout` | مهلة الطلب بالثواني |
| `--depth` | عمق الزحف |
| `--crawl-limit` | حد الصفحات المزحوفة |
| `--rps` | حد الطلبات/ثانية |
| `-k, --insecure` | تجاهل تحقق شهادة SSL |
| `--proxy` | بروكسي |
| `--cookie` | كوكي الجلسة |
| `-H, --header` | هيدر إضافي (قابل للتكرار) |
| `--selftest` | اختبار داخلي على سيرفر وهمي (بدون إنترنت) |

## الاختبار الذاتي

```bash
python3 vulnscan.py --selftest
```

يشغّل سيرفر محلي مصاب عمدًا ويتأكد أن الأداة تكتشف: XSS، SQLi، LFI، غياب HSTS، تسريب X-Powered-By، وكشف `.env`.

## المخرجات

- `scan_results/requests.log` - لوج كامل لكل طلب (JSONL: وقت، URL، status، زمن، خطأ).
- `scan_results/vulnscan_<host>_<ts>.txt` - تقرير نصي كامل.
- `scan_results/vulnscan_<host>_<ts>.json` - تقرير منظم (آلي).
- `scan_results/vulnscan_<host>_<ts>.md` - تقرير Markdown.

## هيكل الـ Finding

كل ملاحظة تحتوي: ID، Title، Severity، CVSS، Category، Asset، Endpoint، Description، Impact، Evidence، Remediation، Retest.

## المتطلبات

- Python 3.10+ (يستخدم `from __future__ import annotations`، `dataclasses`).
- لا تبعيات خارجية.

## الترخيص

MIT - راجع [LICENSE](LICENSE).
