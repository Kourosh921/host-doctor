<?php
/**
 * Host Doctor — one-file, read-only health & security check for shared hosting.
 * 1) Set PASSWORD below (12+ characters)  2) Upload to your web root  3) Open it  4) Delete it when done
 */
declare(strict_types=1);

const PASSWORD = '';          // <-- رمز خود را اینجا بنویسید / set your password here
const MAX_FILES = 8000;
const MAX_SECONDS = 15;

header('X-Robots-Tag: noindex, nofollow');
header('X-Frame-Options: DENY');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'");
header('Cache-Control: no-store');

session_name('hostdoctor');
session_set_cookie_params(['httponly' => true, 'samesite' => 'Strict', 'secure' => !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off']);
session_start();

if (isset($_GET['lang'])) {
    $_SESSION['lang'] = $_GET['lang'] === 'en' ? 'en' : 'fa';
}
$lang = $_SESSION['lang'] ?? 'fa';

function t(string $fa, string $en): string { global $lang; return $lang === 'en' ? $en : $fa; }
function e(string $v): string { return htmlspecialchars($v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }

function page(string $body): never
{
    global $lang;
    $dir = $lang === 'en' ? 'ltr' : 'rtl';
    echo "<!doctype html><html lang=\"$lang\" dir=\"$dir\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Host Doctor</title><style>
body{margin:0;background:#0b1020;color:#e8eefc;font:15px/1.8 system-ui,Tahoma,sans-serif}main{max-width:860px;margin:auto;padding:20px}
a{color:#5fd4c0}.card{background:#131c33;border:1px solid #25324f;border-radius:14px;padding:14px 18px;margin:12px 0;border-inline-start:6px solid #3ecf8e}
.warn{border-inline-start-color:#f5b942}.bad{border-inline-start-color:#ef5b6c}.info{border-inline-start-color:#5b8def}
h3{margin:0 0 4px;font-size:16px}pre{direction:ltr;text-align:left;white-space:pre-wrap;word-break:break-all;background:#080d1a;padding:10px;border-radius:8px;margin:6px 0;font-size:12px}
.score{font-size:56px;font-weight:800}input,button{font:inherit;padding:10px 14px;border-radius:9px;border:1px solid #35445e;background:#0b1425;color:#fff}button{background:#2b9d8b;border:0;cursor:pointer}
</style></head><body><main><p><a href=\"?lang=fa\">فارسی</a> · <a href=\"?lang=en\">English</a></p><h1>🩺 " . t('دکتر هاست', 'Host Doctor') . "</h1>$body</main></body></html>";
    exit;
}

if (strlen(PASSWORD) < 12) {
    http_response_code(403);
    page('<div class="card warn">' . t('برای امنیت، اول فایل را ویرایش کنید و در خط <code>const PASSWORD</code> رمزی با حداقل ۱۲ کاراکتر بنویسید.', 'For safety, edit this file first and set <code>const PASSWORD</code> to at least 12 characters.') . '</div>');
}

$csrf = $_SESSION['csrf'] ??= bin2hex(random_bytes(32));
$csrfOk = $_SERVER['REQUEST_METHOD'] === 'POST' && hash_equals($csrf, (string) ($_POST['csrf'] ?? ''));
$hidden = '<input type="hidden" name="csrf" value="' . $csrf . '">';

/** محدودیت تلاش ورود، مستقل از کوکی مهاجم */
function attempts(bool $add): int
{
    $f = sys_get_temp_dir() . '/hd_' . hash('sha256', __FILE__ . ($_SERVER['REMOTE_ADDR'] ?? ''));
    $list = array_filter(explode("\n", (string) @file_get_contents($f)), fn($x) => (int) $x > time() - 600);
    if ($add) {
        $list[] = (string) time();
        @file_put_contents($f, implode("\n", $list), LOCK_EX);
    }
    return count($list);
}

if (empty($_SESSION['ok'])) {
    $msg = '';
    if ($csrfOk && isset($_POST['password'])) {
        if (attempts(false) >= 5) {
            $msg = t('تلاش‌ها زیاد است؛ ده دقیقه دیگر.', 'Too many attempts. Try again in 10 minutes.');
        } elseif (hash_equals(hash('sha256', PASSWORD), hash('sha256', (string) $_POST['password']))) {
            session_regenerate_id(true);
            $_SESSION['ok'] = true;
            header('Location: ?');
            exit;
        } else {
            attempts(true);
            sleep(1);
            $msg = t('رمز اشتباه است.', 'Wrong password.');
        }
    }
    page(($msg ? '<div class="card bad">' . e($msg) . '</div>' : '') . '<form method="post">' . $hidden . '<input type="password" name="password" placeholder="' . t('رمز', 'Password') . '" required> <button>' . t('ورود', 'Sign in') . '</button></form>');
}

if ($csrfOk && ($_POST['action'] ?? '') === 'selfdelete') {
    $ok = @unlink(__FILE__);
    $_SESSION = [];
    page('<div class="card ' . ($ok ? '' : 'bad') . '">' . ($ok ? t('فایل دکتر هاست حذف شد.', 'Host Doctor deleted itself.') : t('حذف نشد؛ دستی پاک کنید.', 'Could not delete; remove it manually.')) . '</div>');
}

$results = [];
function add(string $level, string $title, string $fix = '', array $lines = []): void
{
    global $results;
    $results[] = compact('level', 'title', 'fix', 'lines');
}

// ---------- PHP & settings
$v = PHP_VERSION;
if (version_compare($v, '8.2', '<')) add('bad', "PHP $v", t('این نسخه پشتیبانی امنیتی ندارد؛ از پنل هاست PHP 8.3 یا بالاتر انتخاب کنید.', 'No security support. Switch to PHP 8.3+ in your hosting panel.'));
elseif (version_compare($v, '8.3', '<')) add('warn', "PHP $v", t('پشتیبانی این نسخه رو به پایان است؛ به ۸.۳ یا بالاتر بروید.', 'Support is ending. Move to 8.3+.'));
else add('ok', "PHP $v");

$missing = array_values(array_filter(['pdo_mysql', 'mbstring', 'curl', 'openssl', 'gd', 'zip', 'fileinfo'], fn($m) => !extension_loaded($m)));
$missing ? add('warn', t('ماژول‌های رایج غیرفعال', 'Common extensions missing'), t('اگر برنامه‌تان لازم دارد، از Select PHP Version فعال کنید.', 'Enable them in “Select PHP Version” if your app needs them.'), $missing)
    : add('ok', t('ماژول‌های رایج فعال‌اند', 'Common extensions are enabled'));

$https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || ($_SERVER['SERVER_PORT'] ?? '') === '443';
$https ? add('ok', 'HTTPS') : add('bad', t('این صفحه بدون HTTPS باز شده', 'This page was opened without HTTPS'), t('SSL را فعال و انتقال به https را اجباری کنید.', 'Enable SSL and force https.'));

$flag = fn(string $k) => filter_var(ini_get($k), FILTER_VALIDATE_BOOLEAN);
if ($flag('display_errors')) add('warn', 'display_errors = On', t('خطاها به بازدیدکننده نشان داده می‌شوند؛ خاموشش کنید.', 'Errors are shown to visitors. Turn it off.'));
if ($flag('expose_php')) add('warn', 'expose_php = On', t('نسخهٔ PHP در هدرها دیده می‌شود.', 'PHP version is advertised in headers.'));
if ($flag('allow_url_include')) add('bad', 'allow_url_include = On', t('خطرناک است؛ خاموش کنید.', 'Dangerous. Turn it off.'));
add('info', t('محدودیت‌ها', 'Limits'), '', [
    'memory_limit=' . ini_get('memory_limit'), 'upload_max_filesize=' . ini_get('upload_max_filesize'),
    'post_max_size=' . ini_get('post_max_size'), 'max_execution_time=' . ini_get('max_execution_time'),
    'open_basedir=' . (ini_get('open_basedir') ?: '-'), 'disable_functions=' . (ini_get('disable_functions') ?: '-'),
]);
if (function_exists('disk_free_space') && ($free = @disk_free_space(__DIR__)) !== false) {
    add($free < 200 * 1048576 ? 'warn' : 'info', t('فضای آزاد دیسک سرور', 'Free disk space on the server') . ': ' . round($free / 1073741824, 1) . ' GB',
        t('سهمیهٔ حساب خودتان را از پنل هاست ببینید.', 'Check your own account quota in the hosting panel.'));
}

// ---------- files
$exposed = $writable = $suspect = $uploadsPhp = $logs = [];
$start = time();
$count = 0;
$partial = false;
$root = __DIR__;
$patterns = [
    '/\beval\s*\(\s*@?(base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(/i',
    '/\b(eval|assert|system|shell_exec|passthru|exec|popen)\s*\(\s*@?\$_(GET|POST|REQUEST|COOKIE)\b/i',
    '/\$_(GET|POST|REQUEST|COOKIE)\s*\[[^\]]*\]\s*\(/',
];
$stack = [$root];
while ($stack) {
    $dir = array_pop($stack);
    foreach (@scandir($dir) ?: [] as $name) {
        if ($name === '.' || $name === '..') continue;
        if (++$count > MAX_FILES || time() - $start > MAX_SECONDS) { $partial = true; break 2; }
        $path = "$dir/$name";
        $rel = substr($path, strlen($root) + 1);
        if ($path === __FILE__ || is_link($path)) continue;
        $perms = @fileperms($path);
        if ($perms !== false && ($perms & 0002)) $writable[] = $rel;
        if (is_dir($path)) {
            if ($name === '.git') { $exposed[] = "$rel/"; continue; }
            if (!in_array($name, ['node_modules', 'vendor'], true)) $stack[] = $path;
            continue;
        }
        if (preg_match('/^\.env($|\.(?!example))|\.(sql|bak|old|swp|zip|tar|gz|rar|7z)$|~$|^(phpinfo|info|install|setup)\.php$/i', $name)) $exposed[] = $rel;
        if (preg_match('/^(error_log|.*\.log)$/i', $name)) $logs[] = $path;
        if (preg_match('/\.(php\d?|phtml|phar)$/i', $name)) {
            if (preg_match('#(^|/)uploads?/#i', $rel)) $uploadsPhp[] = $rel;
            if (filesize($path) < 1048576) {
                $code = (string) @file_get_contents($path);
                foreach ($patterns as $p) {
                    if (preg_match($p, $code)) { $suspect[] = $rel; break; }
                }
            }
        }
    }
}
$report = function (array $list, string $level, string $title, string $fix, string $okTitle) {
    $list ? add($level, $title . ' (' . count($list) . ')', $fix, array_slice($list, 0, 30)) : add('ok', $okTitle);
};
$report($suspect, 'bad', t('کد مشکوک؛ بررسی دستی لازم است', 'Suspicious code, review by hand'), t('لزوماً آلوده نیست. اگر این فایل را نمی‌شناسید، با نسخهٔ سالم مقایسه کنید و رمزها را عوض کنید.', 'Not proof of infection. If you don’t recognise the file, compare with a clean copy and rotate passwords.'), t('الگوی مشکوکی پیدا نشد', 'No suspicious patterns found'));
$report($uploadsPhp, 'bad', t('فایل PHP داخل پوشهٔ آپلود', 'PHP files inside upload folders'), t('پوشهٔ آپلود نباید کد داشته باشد.', 'Upload folders should not contain code.'), t('کدی در پوشهٔ آپلود نیست', 'No code in upload folders'));
$report($exposed, 'warn', t('فایل‌هایی که ممکن است از وب دانلود شوند', 'Files that may be downloadable from the web'), t('به بیرون از public_html منتقل یا حذف کنید.', 'Move them outside the web root or delete them.'), t('فایل حساس رهاشده‌ای پیدا نشد', 'No leftover sensitive files'));
$report($writable, 'warn', t('قابل نوشتن برای همه', 'World-writable'), t('مجوز پوشه ۷۵۵ و فایل ۶۴۴ معمولاً کافی است.', '755 for folders and 644 for files is usually enough.'), t('مجوزها مناسب‌اند', 'Permissions look fine'));

$ini = (string) ini_get('error_log');
if ($ini !== '' && @is_file($ini)) $logs[] = $ini;
foreach (array_slice(array_unique($logs), 0, 3) as $log) {
    $h = @fopen($log, 'rb');
    if (!$h) continue;
    fseek($h, max(0, (int) filesize($log) - 4000));
    $tail = array_slice(array_filter(explode("\n", (string) stream_get_contents($h))), -8);
    fclose($h);
    if ($tail) add('info', t('آخرین خطاها: ', 'Latest log lines: ') . basename($log), '', $tail);
}
if ($partial) add('warn', t('بررسی فایل‌ها کامل نشد (محدودیت زمان یا تعداد)', 'File scan is partial (time or count limit)'));

$bad = count(array_filter($results, fn($r) => $r['level'] === 'bad'));
$warn = count(array_filter($results, fn($r) => $r['level'] === 'warn'));
$order = ['bad' => 0, 'warn' => 1, 'info' => 2, 'ok' => 3];
usort($results, fn($a, $b) => $order[$a['level']] <=> $order[$b['level']]);
$icon = ['bad' => '⛔', 'warn' => '⚠️', 'info' => 'ℹ️', 'ok' => '✅'];

$html = '<p class="score">' . max(0, 100 - 20 * $bad - 7 * $warn) . '<small>/100</small></p><p>' . e(t("$bad مورد مهم، $warn هشدار، $count فایل و پوشه بررسی شد.", "$bad critical, $warn warnings, $count items scanned.")) . '</p>';
foreach ($results as $r) {
    $html .= '<div class="card ' . $r['level'] . '"><h3>' . $icon[$r['level']] . ' <bdi>' . e($r['title']) . '</bdi></h3>'
        . ($r['fix'] ? '<div>' . e($r['fix']) . '</div>' : '')
        . ($r['lines'] ? '<pre>' . e(implode("\n", $r['lines'])) . '</pre>' : '') . '</div>';
}
$html .= '<form method="post">' . $hidden . '<input type="hidden" name="action" value="selfdelete"><button>' . t('کارم تمام شد؛ این فایل را حذف کن', 'Done: delete this file') . '</button></form>'
    . '<p><small>' . t('این ابزار جایگزین اسکن امنیتی کامل نیست.', 'This is not a substitute for a full security audit.') . '</small></p>';
page($html);
