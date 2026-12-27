# 🩺 Host Doctor

**One PHP file that checks your shared hosting. No SSH, no Composer, no install.**

![screenshot](docs/screenshot.png)

## Use
1. Open `doctor.php` and set `const PASSWORD` (12+ characters).
2. Upload it to `public_html` with your file manager.
3. Visit `https://your-site/doctor.php`.
4. Fix what it finds, then press **delete this file**.

> ⚠️ Never commit or share your copy with a real password in it.

## What it checks
PHP version and extensions · HTTPS · risky php.ini flags · leftover `.env`, dumps and archives · `.git` folders · world-writable files · common web-shell patterns · PHP inside upload folders · latest error log lines.

It only reads (the one exception is deleting itself when you ask). Findings are hints, not proof: it is not a full security audit or malware scanner.

---
## فارسی
یک فایل PHP برای بررسی سلامت و امنیت هاست اشتراکی، بدون SSH. رمز را داخل فایل بنویسید، در `public_html` آپلود کنید، باز کنید و بعد از کار حذفش کنید.

MIT License
