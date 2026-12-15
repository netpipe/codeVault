<?php
/* ============================================================================
   CodeVault — single-file encrypted source hosting server (PHP + SQLite)
   ----------------------------------------------------------------------------
   Features : users, repos, browse/history/search, admin panel, diff-based
              push/pull sync API, AES-256-GCM encryption at rest
   Requires : PHP 7.4+, ext pdo_sqlite, ext openssl
   Quickstart:
       php -S 0.0.0.0:8080 vault.php
       open http://localhost:8080/vault.php  ->  create admin account
   Notes:
     * Data lives in ./data/ (auto-created). Back up that whole folder.
       Losing data/secret.key makes encrypted content unrecoverable.
     * Dev server above is safe because this file acts as router (static
       files, including /data/*, are never served). On Apache/nginx still
       deny /data/ (an .htaccess is auto-written) and use HTTPS.
     * API endpoint is THIS file:  vault.php?a=...   (see bottom + README)
   ============================================================================ */

/* ============================== CONFIG ==================================== */
define('SITE_NAME',      'CodeVault');
define('DATA_DIR',       __DIR__ . '/data');
define('ENC_KEY',        '');                 // optional: 64 hex chars (32 bytes).
                                              // empty = auto key in DATA_DIR/secret.key
define('MAX_PUSH_BYTES', 25 * 1024 * 1024);   // max push payload
define('MAX_FILE_BYTES', 4 * 1024 * 1024);    // max single file
define('SESSION_NAME',   'vaultsid');

define('CSS', <<<'CSSEOT'
:root{--bg:#0d1117;--panel:#161b22;--panel2:#1c2129;--border:#30363d;--text:#e6edf3;--muted:#8b949e;--accent:#58a6ff;--green:#3fb950;--red:#f85149;--mark:#4d3800}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.55 -apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
code,pre{font-family:ui-monospace,SFMono-Regular,Consolas,"Courier New",monospace;font-size:12.5px}
code{background:#21262d;border:1px solid var(--border);border-radius:4px;padding:1px 5px}
.wrap{max-width:1100px;margin:0 auto;padding:0 18px}
.topbar{background:var(--panel);border-bottom:1px solid var(--border)}
.navrow{display:flex;align-items:center;gap:14px;height:54px}
.brand{font-weight:700;color:var(--text);font-size:16px}.brand:hover{text-decoration:none}
.navsearch{flex:1;max-width:420px}
.navsearch input{width:100%;background:var(--bg);border:1px solid var(--border);border-radius:6px;color:var(--text);padding:5px 10px}
.navlinks{display:flex;align-items:center;gap:14px;margin-left:auto;white-space:nowrap}
main.wrap{padding-top:22px;padding-bottom:40px;min-height:calc(100vh - 110px)}
.panel{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:16px 18px;margin:14px 0}
.panel.pad0{padding:0;overflow:hidden}
.narrow{max-width:460px;margin:40px auto}
h1{font-size:22px;margin:6px 0 12px}
h2.sub{font-size:15px;color:var(--muted);margin:22px 0 8px;text-transform:uppercase;letter-spacing:.06em}
label{display:block;margin:10px 0}
input[type=text],input[type=email],input[type=password],input:not([type]),textarea{background:var(--bg);border:1px solid var(--border);border-radius:6px;color:var(--text);padding:7px 10px;width:100%;max-width:420px;font:inherit}
textarea{max-width:100%}
.chk{display:flex;gap:8px;align-items:center}
.btn{display:inline-block;background:#238636;border:1px solid rgba(240,246,252,.1);color:#fff;border-radius:6px;padding:7px 16px;cursor:pointer;font:inherit}
.btn:hover{background:#2ea043;text-decoration:none}
.btn.small{padding:3px 10px;font-size:12.5px}
.btn.danger,.mini.danger{background:#da3633}.btn.danger:hover{background:#f85149}
.linklike{background:none;border:none;color:var(--accent);cursor:pointer;font:inherit;padding:0}
.mini{background:var(--panel2);border:1px solid var(--border);color:var(--text);border-radius:5px;padding:2px 8px;cursor:pointer;font-size:12px;margin-right:4px}
.inline{display:inline}
.flash{border:1px solid;border-radius:6px;padding:10px 14px;margin:10px 0}
.flash.ok{border-color:var(--green);background:rgba(63,185,80,.12)}
.flash.err{border-color:var(--red);background:rgba(248,81,73,.12)}
.notice{border:1px solid #d29922;background:rgba(210,153,34,.12);border-radius:6px;padding:10px 14px;margin:10px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:12px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:14px 16px}
.cardhead{font-weight:600;margin-bottom:4px}
.desc{color:var(--muted);font-size:13px;margin:4px 0;overflow-wrap:anywhere}
.meta{color:var(--muted);font-size:12px;margin-top:6px}
.badge{display:inline-block;background:#21262d;border:1px solid var(--border);border-radius:20px;font-size:11px;color:var(--muted);padding:0 8px;margin-left:6px;vertical-align:middle}
table.list{width:100%;border-collapse:collapse}
table.list td,table.list th{padding:8px 14px;border-bottom:1px solid var(--border);text-align:left}
table.list tr:last-child td{border-bottom:none}
td.num{text-align:right;color:var(--muted);white-space:nowrap}
td.icon{width:28px;color:var(--muted)}
th{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.05em}
.crumbs{margin:14px 0 6px;color:var(--muted)}
.repohead{margin-bottom:4px}
.repoactions{margin:10px 0}
.clonebox{margin:10px 0;color:var(--muted)}
.clonebox pre{background:var(--bg);border:1px solid var(--border);border-radius:6px;padding:10px;overflow:auto}
table.code{border-collapse:collapse;width:100%;font-family:ui-monospace,Consolas,monospace;font-size:12.5px}
table.code td{padding:0 10px;white-space:pre;vertical-align:top}
td.ln{color:#57606a;text-align:right;user-select:none;width:1%;min-width:38px;border-right:1px solid var(--border)}
td.lc{overflow-wrap:anywhere}
.filemeta{margin:10px 0;display:flex;gap:8px;align-items:center}
.readme{white-space:pre-wrap;max-height:480px;overflow:auto;margin:0}
.hunkhead{background:#1f2937;color:var(--muted);padding:4px 12px;font-family:ui-monospace,Consolas,monospace;font-size:12px}
table.hunk{border-collapse:collapse;width:100%;font-family:ui-monospace,Consolas,monospace;font-size:12.5px}
table.hunk td{padding:0 8px;white-space:pre-wrap}
table.hunk td.ln{color:#57606a;text-align:right;user-select:none;width:1%;min-width:34px;border-right:1px solid var(--border)}
td.ladd{color:var(--green);font-weight:700}
td.ldel{color:var(--red);font-weight:700}
td.lctx{color:var(--muted)}
.addbg{background:rgba(63,185,80,.15)}
.delbg{background:rgba(248,81,73,.15)}
.filehead{padding:10px 14px;border-bottom:1px solid var(--border);background:var(--panel2)}
.muted{color:var(--muted)}
.pad{padding:12px 14px}
.searchbar{display:flex;gap:8px;align-items:center;margin:10px 0}
.searchbar input[type=text]{max-width:480px}
.hit{background:var(--panel);border:1px solid var(--border);border-radius:8px;margin:10px 0;padding:10px 14px;overflow-x:auto}
mark{background:var(--mark);color:var(--text);border-radius:3px;padding:0 1px}
.tabs{display:flex;gap:6px;margin:14px 0}
.tab{padding:6px 14px;border:1px solid var(--border);border-radius:6px;color:var(--muted)}
.tab.active{background:var(--panel2);color:var(--text)}
.tab:hover{text-decoration:none;border-color:var(--muted)}
.stats{display:grid;grid-template-columns:repeat(auto-fill,minmax(140px,1fr));gap:12px;margin:14px 0}
.stat{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:14px;text-align:center}
.stat .n{font-size:20px;font-weight:700}
footer.foot{color:var(--muted);font-size:12px;padding-bottom:26px}
CSSEOT
);

/* ============================== CORE ====================================== */

error_reporting(E_ALL);
ini_set('display_errors', '0');
ini_set('log_errors', '1');

class ApiError extends Exception {
    public $code;
    public function __construct(int $code, string $msg) { parent::__construct($msg); $this->code = $code; }
}

function is_post(): bool { return ($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST'; }

/* ---- encryption at rest (AES-256-GCM) ---- */

function vault_key(): string {
    static $k = null;
    if ($k !== null) return $k;
    if (defined('ENC_KEY') && preg_match('/^[0-9a-fA-F]{64}$/', ENC_KEY)) return $k = hex2bin(ENC_KEY);
    if (!is_dir(DATA_DIR)) @mkdir(DATA_DIR, 0750, true);
    $f = DATA_DIR . '/secret.key';
    if (!is_file($f)) { file_put_contents($f, bin2hex(random_bytes(32))); @chmod($f, 0600); }
    return $k = hex2bin(trim(file_get_contents($f)));
}

function enc_data(string $plain): string {
    $iv = random_bytes(12); $tag = '';
    $ct = openssl_encrypt($plain, 'aes-256-gcm', vault_key(), OPENSSL_RAW_DATA, $iv, $tag, '', 16);
    return $iv . $tag . $ct;
}

function dec_data(?string $blob): string {
    if ($blob === null || strlen($blob) < 28) return '';
    $iv = substr($blob, 0, 12); $tag = substr($blob, 12, 16); $ct = substr($blob, 28);
    $p = openssl_decrypt($ct, 'aes-256-gcm', vault_key(), OPENSSL_RAW_DATA, $iv, $tag);
    return $p === false ? '' : $p;
}

/* ---- database ---- */

function db(): PDO {
    static $pdo = null;
    if ($pdo === null) {
        if (!is_dir(DATA_DIR)) @mkdir(DATA_DIR, 0750, true);
        @file_put_contents(DATA_DIR . '/.htaccess', "Require all denied\nDeny from all\n");
        @file_put_contents(DATA_DIR . '/index.html', '');
        $pdo = new PDO('sqlite:' . DATA_DIR . '/vault.db');
        $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $pdo->exec('PRAGMA journal_mode = WAL');
        $pdo->exec('PRAGMA foreign_keys = ON');
        $pdo->exec('PRAGMA busy_timeout = 5000');
        $pdo->exec("
        CREATE TABLE IF NOT EXISTS users (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          username TEXT NOT NULL UNIQUE COLLATE NOCASE,
          email TEXT DEFAULT '',
          pass_hash TEXT NOT NULL,
          api_key_hash TEXT,
          role TEXT NOT NULL DEFAULT 'user',
          status TEXT NOT NULL DEFAULT 'active',
          created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS repos (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          name TEXT NOT NULL,
          description TEXT DEFAULT '',
          is_private INTEGER NOT NULL DEFAULT 0,
          head_commit TEXT,
          created_at INTEGER NOT NULL,
          updated_at INTEGER NOT NULL,
          UNIQUE (owner_id, name)
        );
        CREATE TABLE IF NOT EXISTS commits (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
          hash TEXT NOT NULL UNIQUE,
          parent TEXT,
          user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
          message TEXT DEFAULT '',
          created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS files (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
          path TEXT NOT NULL,
          version_id INTEGER,
          sha TEXT NOT NULL,
          size INTEGER NOT NULL DEFAULT 0,
          UNIQUE (repo_id, path)
        );
        CREATE TABLE IF NOT EXISTS file_versions (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
          commit_hash TEXT NOT NULL,
          path TEXT NOT NULL,
          action TEXT NOT NULL,
          content BLOB,
          diff BLOB,
          sha TEXT,
          size INTEGER,
          created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_fv_repo_path ON file_versions(repo_id, path, id);
        CREATE INDEX IF NOT EXISTS idx_fv_commit ON file_versions(repo_id, commit_hash);
        CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE IF NOT EXISTS login_attempts (ip TEXT NOT NULL, at INTEGER NOT NULL);
        INSERT OR IGNORE INTO settings (key, value) VALUES ('registration_open', '1');
        INSERT OR IGNORE INTO settings (key, value) VALUES ('notice', '');
        ");
    }
    return $pdo;
}

function q(string $sql, array $p = []): PDOStatement { $s = db()->prepare($sql); $s->execute($p); return $s; }
function one(string $sql, array $p = []): ?array { $r = q($sql, $p)->fetch(PDO::FETCH_ASSOC); return $r === false ? null : $r; }
function all(string $sql, array $p = []): array { return q($sql, $p)->fetchAll(PDO::FETCH_ASSOC); }
function val(string $sql, array $p = []) { $v = q($sql, $p)->fetchColumn(); return $v === false ? null : $v; }
function setting(string $k, string $d = ''): string { $v = val('SELECT value FROM settings WHERE key=?', [$k]); return $v === null ? $d : $v; }

/* =========================== DIFF ENGINE ==================================
   LINE CONVENTION (clients must match exactly):
     lines   = content.split('\n')   // keep trailing '' if file ends with \n
     content = join(lines, '\n')
   Hashes: sha256 hex of the raw content bytes.
=========================================================================== */

function diff_split(string $s): array { return $s === '' ? [] : explode("\n", $s); }

function diff_ops(string $old, string $new): array {
    $a = diff_split($old); $b = diff_split($new);
    $n = count($a); $m = count($b);
    if ($n * $m > 4000000) { // too big for LCS: naive replace
        $ops = [];
        foreach ($a as $l) $ops[] = ['-', $l];
        foreach ($b as $l) $ops[] = ['+', $l];
        return $ops;
    }
    $dp = [];
    for ($i = 0; $i <= $n; $i++) $dp[$i] = array_fill(0, $m + 1, 0);
    for ($i = $n - 1; $i >= 0; $i--) {
        for ($j = $m - 1; $j >= 0; $j--) {
            $dp[$i][$j] = ($a[$i] === $b[$j]) ? $dp[$i + 1][$j + 1] + 1 : max($dp[$i + 1][$j], $dp[$i][$j + 1]);
        }
    }
    $ops = []; $i = 0; $j = 0;
    while ($i < $n && $j < $m) {
        if ($a[$i] === $b[$j]) { $ops[] = [' ', $a[$i]]; $i++; $j++; }
        elseif ($dp[$i + 1][$j] >= $dp[$i][$j + 1]) { $ops[] = ['-', $a[$i]]; $i++; }
        else { $ops[] = ['+', $b[$j]]; $j++; }
    }
    while ($i < $n) $ops[] = ['-', $a[$i++]];
    while ($j < $m) $ops[] = ['+', $b[$j++]];
    return $ops;
}

function diff_hunks(array $ops, int $context = 3): array {
    $changed = [];
    foreach ($ops as $k => $op) if ($op[0] !== ' ') $changed[] = $k;
    if (!$changed) return [];
    $groups = []; $s = $changed[0]; $e2 = $changed[0];
    for ($x = 1; $x < count($changed); $x++) {
        $k = $changed[$x];
        if ($k - $e2 <= 2 * $context) $e2 = $k;
        else { $groups[] = [$s, $e2]; $s = $e2 = $k; }
    }
    $groups[] = [$s, $e2];
    $hunks = [];
    foreach ($groups as [$gs, $ge]) {
        $start = max(0, $gs - $context);
        $end = min(count($ops) - 1, $ge + $context);
        $oi = 0; $ni = 0;
        for ($k = 0; $k < $start; $k++) {
            if ($ops[$k][0] !== '+') $oi++;
            if ($ops[$k][0] !== '-') $ni++;
        }
        $lines = []; $oc = 0; $nc = 0;
        for ($k = $start; $k <= $end; $k++) {
            $lines[] = $ops[$k];
            if ($ops[$k][0] !== '+') $oc++;
            if ($ops[$k][0] !== '-') $nc++;
        }
        $hunks[] = [
            'old_start' => $oc === 0 ? $oi : $oi + 1,
            'old_count' => $oc,
            'new_start' => $nc === 0 ? $ni : $ni + 1,
            'new_count' => $nc,
            'lines' => $lines,
        ];
    }
    return $hunks;
}

function make_unified_diff(string $old, string $new, string $path): string {
    if ($old === $new) return '';
    $hunks = diff_hunks(diff_ops($old, $new));
    $out = "--- a/$path\n+++ b/$path\n";
    foreach ($hunks as $h) {
        $out .= "@@ -{$h['old_start']},{$h['old_count']} +{$h['new_start']},{$h['new_count']} @@\n";
        foreach ($h['lines'] as [$t, $l]) $out .= $t . $l . "\n";
    }
    return $out;
}

function parse_unified_diff(string $text): array {
    $text = str_replace("\r\n", "\n", $text);
    $lines = explode("\n", $text);
    $hunks = []; $cur = -1;
    foreach ($lines as $line) {
        if (preg_match('/^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/', $line, $m)) {
            $hunks[] = [
                'old_start' => (int)$m[1],
                'old_count' => (isset($m[2]) && $m[2] !== '') ? (int)$m[2] : 1,
                'new_start' => (int)$m[3],
                'new_count' => (isset($m[4]) && $m[4] !== '') ? (int)$m[4] : 1,
                'lines' => [],
            ];
            $cur = count($hunks) - 1;
            continue;
        }
        if ($cur < 0) continue;
        $h = &$hunks[$cur];
        if ($line === '') { // blank line may be a stripped empty context line
            $oc = 0; $nc = 0;
            foreach ($h['lines'] as [$t, $c]) { if ($t !== '+') $oc++; if ($t !== '-') $nc++; }
            if ($oc < $h['old_count'] || $nc < $h['new_count']) $h['lines'][] = [' ', ''];
            continue;
        }
        if ($line[0] === '\\') continue; // "\ No newline at end of file"
        if ($line[0] === ' ' || $line[0] === '+' || $line[0] === '-') {
            $h['lines'][] = [$line[0], substr($line, 1)];
        }
        unset($h);
    }
    return $hunks;
}

function apply_unified_diff(string $original, array $hunks): array {
    $orig = diff_split($original);
    usort($hunks, function ($a, $b) {
        $pa = $a['old_count'] === 0 ? $a['old_start'] : $a['old_start'] - 1;
        $pb = $b['old_count'] === 0 ? $b['old_start'] : $b['old_start'] - 1;
        return $pb <=> $pa; // bottom-up so indexes stay valid
    });
    $out = $orig;
    foreach ($hunks as $h) {
        $start = $h['old_count'] === 0 ? $h['old_start'] : $h['old_start'] - 1;
        $pos = $start;
        $seg = [];
        foreach ($h['lines'] as [$t, $c]) {
            if ($t === '+') { $seg[] = $c; continue; }
            if ($pos >= count($orig) || $orig[$pos] !== $c) {
                return ['ok' => false, 'error' => 'context mismatch at original line ' . ($pos + 1)];
            }
            if ($t === ' ') $seg[] = $c;
            $pos++;
        }
        array_splice($out, $start, $pos - $start, $seg);
    }
    return ['ok' => true, 'text' => implode("\n", $out)];
}

/* =========================== HELPERS ====================================== */

function str_lower(string $s): string { return function_exists('mb_strtolower') ? mb_strtolower($s) : strtolower($s); }
function str_cut(string $s, int $n): string { return function_exists('mb_substr') ? mb_substr($s, 0, $n) : substr($s, 0, $n); }
function e(?string $s): string { return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8'); }
function url(string $r, array $extra = []): string { return '?' . http_build_query(array_merge(['r' => $r], $extra)); }
function redirect(string $u): void { header('Location: ' . $u); exit; }

function api_base_url(): string {
    $https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
          || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');
    $host = $_SERVER['HTTP_HOST'] ?? 'localhost';
    $path = strtok($_SERVER['REQUEST_URI'] ?? '/vault.php', '?');
    if ($path === '') $path = '/';
    return ($https ? 'https://' : 'http://') . $host . $path;
}

function security_headers(): void {
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: SAMEORIGIN');
    header('Referrer-Policy: same-origin');
}

function timeago(int $ts): string {
    $d = time() - $ts;
    if ($d < 60) return $d . 's ago';
    if ($d < 3600) return floor($d / 60) . 'm ago';
    if ($d < 86400) return floor($d / 3600) . 'h ago';
    if ($d < 86400 * 30) return floor($d / 86400) . 'd ago';
    return date('Y-m-d', $ts);
}

function normalize_path(?string $p): string {
    $p = str_replace('\\', '/', (string)$p);
    $parts = [];
    foreach (explode('/', $p) as $seg) {
        if ($seg === '' || $seg === '.') continue;
        if ($seg === '..') return '';
        $parts[] = $seg;
    }
    $out = implode('/', $parts);
    return strlen($out) > 512 ? '' : $out;
}

function is_binary(string $s): bool { return strpos(substr($s, 0, 8192), "\0") !== false; }

function fmt_bytes(int $b): string {
    if ($b < 1024) return $b . ' B';
    if ($b < 1048576) return round($b / 1024, 1) . ' KB';
    return round($b / 1048576, 2) . ' MB';
}

function new_api_key(): string { return bin2hex(random_bytes(24)); }
function client_ip(): string { return $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0'; }

/* ---- session / auth / csrf / flash ---- */

function start_session(): void {
    if (session_status() === PHP_SESSION_ACTIVE) return;
    session_name(SESSION_NAME);
    session_set_cookie_params([
        'lifetime' => 0, 'path' => '/',
        'httponly' => true, 'samesite' => 'Lax',
        'secure' => (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
                 || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https'),
    ]);
    session_start();
}

function current_user(): ?array {
    static $cached = false;
    if ($cached === false) {
        $cached = null;
        if (!empty($_SESSION['uid'])) {
            $u = one('SELECT * FROM users WHERE id = ?', [$_SESSION['uid']]);
            if ($u && $u['status'] === 'active') $cached = $u;
        }
    }
    return $cached;
}

function login_user(array $u): void {
    session_regenerate_id(true);
    $_SESSION['uid'] = (int)$u['id'];
    $_SESSION['csrf'] = bin2hex(random_bytes(16));
}

function logout_user(): void {
    $_SESSION = [];
    if (ini_get('session.use_cookies')) {
        $p = session_get_cookie_params();
        setcookie(session_name(), '', time() - 42000, $p['path'], $p['domain'], $p['secure'], $p['httponly']);
    }
    session_destroy();
}

function require_login(): void { if (!current_user()) { flash('Please log in first.', 'err'); redirect(url('login')); } }
function require_admin(): void { require_login(); if (current_user()['role'] !== 'admin') { http_response_code(403); exit('403 Forbidden'); } }

function csrf_token(): string { if (empty($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(16)); return $_SESSION['csrf']; }
function csrf_field(): string { return '<input type="hidden" name="csrf" value="' . csrf_token() . '">'; }
function csrf_check(): void {
    $t = $_POST['csrf'] ?? '';
    if (!is_string($t) || $t === '' || !hash_equals(csrf_token(), $t)) { http_response_code(400); exit('Invalid CSRF token.'); }
}

function flash(string $msg, string $type = 'ok'): void { $_SESSION['flash'][] = [$type, $msg]; }
function flashes(): array { $f = $_SESSION['flash'] ?? []; unset($_SESSION['flash']); return $f; }

function throttle_ok(string $ip): bool {
    q('DELETE FROM login_attempts WHERE at < ?', [time() - 900]);
    return (int)val('SELECT COUNT(*) FROM login_attempts WHERE ip = ?', [$ip]) < 10;
}
function throttle_hit(string $ip): void { q('INSERT INTO login_attempts (ip, at) VALUES (?, ?)', [$ip, time()]); }

/* ---- repo helpers ---- */

function resolve_repo(?string $full): ?array {
    if (!is_string($full) || strpos($full, '/') === false) return null;
    [$owner, $name] = explode('/', $full, 2);
    return one('SELECT r.*, u.username AS owner FROM repos r JOIN users u ON u.id = r.owner_id
                WHERE u.username = ? AND r.name = ?', [$owner, $name]);
}

function can_view(array $repo, ?array $u): bool {
    if (!$repo['is_private']) return true;
    return $u !== null && ($u['role'] === 'admin' || (int)$u['id'] === (int)$repo['owner_id']);
}

function can_push(array $repo, ?array $u): bool {
    return $u !== null && ($u['role'] === 'admin' || (int)$u['id'] === (int)$repo['owner_id']);
}

function repo_stats(int $repoId): array {
    return [
        'files'   => (int)val('SELECT COUNT(*) FROM files WHERE repo_id=?', [$repoId]),
        'bytes'   => (int)val('SELECT COALESCE(SUM(size),0) FROM files WHERE repo_id=?', [$repoId]),
        'commits' => (int)val('SELECT COUNT(*) FROM commits WHERE repo_id=?', [$repoId]),
    ];
}

function file_content_at(int $versionId): ?string {
    $v = one('SELECT content FROM file_versions WHERE id = ?', [$versionId]);
    if ($v === null || $v['content'] === null) return null;
    return dec_data($v['content']);
}

/* ============================== API =======================================
   Endpoint = this file with ?a=...   Auth: headers X-User + X-API-Key
   (HTTP Basic also accepted). See bottom of file / README for shapes.
=========================================================================== */

function api_err(int $code, string $msg): void {
    http_response_code($code);
    header('Content-Type: application/json');
    echo json_encode(['ok' => false, 'error' => $msg]);
    exit;
}
function api_out(array $a): void { header('Content-Type: application/json'); echo json_encode($a); exit; }

function api_user(): ?array {
    $u = $_SERVER['HTTP_X_USER'] ?? ($_SERVER['PHP_AUTH_USER'] ?? '');
    $k = $_SERVER['HTTP_X_API_KEY'] ?? ($_SERVER['PHP_AUTH_PW'] ?? '');
    if ($u === '' || $k === '') return null;
    $row = one('SELECT * FROM users WHERE username = ?', [$u]);
    if (!$row || $row['status'] !== 'active' || empty($row['api_key_hash'])) return null;
    if (!hash_equals($row['api_key_hash'], hash('sha256', $k))) return null;
    return $row;
}

function b64d(string $s): string {
    $d = base64_decode($s, true);
    if ($d === false) throw new ApiError(400, 'invalid base64');
    return $d;
}

function require_repo(string $full, ?array $u, string $mode): array {
    $repo = resolve_repo($full);
    if (!$repo) throw new ApiError(404, 'repository not found');
    if ($mode === 'view' && !can_view($repo, $u)) throw new ApiError(403, 'access denied');
    if ($mode === 'push' && !can_push($repo, $u)) throw new ApiError(403, 'push requires owner or admin');
    return $repo;
}

function store_version(int $repoId, string $commitHash, string $path, string $action, ?string $content, ?string $diff, ?string $sha, ?int $size): int {
    q('INSERT INTO file_versions (repo_id,commit_hash,path,action,content,diff,sha,size,created_at) VALUES (?,?,?,?,?,?,?,?,?)',
      [$repoId, $commitHash, $path, $action,
       $content === null ? null : enc_data($content),
       $diff === null ? null : enc_data($diff),
       $sha, $size, time()]);
    return (int)db()->lastInsertId();
}

function upsert_file(int $repoId, string $path, int $versionId, string $sha, int $size): void {
    $ex = one('SELECT id FROM files WHERE repo_id = ? AND path = ?', [$repoId, $path]);
    if ($ex) q('UPDATE files SET version_id=?, sha=?, size=? WHERE id=?', [$versionId, $sha, $size, $ex['id']]);
    else q('INSERT INTO files (repo_id,path,version_id,sha,size) VALUES (?,?,?,?,?)', [$repoId, $path, $versionId, $sha, $size]);
}

function apply_push_file(array $repo, array $f, string $commitHash): string {
    $path = normalize_path($f['path'] ?? '');
    if ($path === '') throw new ApiError(400, 'invalid path');
    $action = $f['action'] ?? 'modify';
    $row = one('SELECT * FROM files WHERE repo_id = ? AND path = ?', [$repo['id'], $path]);

    if ($action === 'create') {
        if ($row) throw new ApiError(409, "already exists: $path");
        $content = b64d($f['content_b64'] ?? '');
        if (strlen($content) > MAX_FILE_BYTES) throw new ApiError(413, "too large: $path");
        $sha = hash('sha256', $content);
        if (!empty($f['new_sha']) && $f['new_sha'] !== $sha) throw new ApiError(400, "new_sha mismatch: $path");
        $vid = store_version($repo['id'], $commitHash, $path, 'create', $content, null, $sha, strlen($content));
        upsert_file($repo['id'], $path, $vid, $sha, strlen($content));
        return $path;
    }

    if ($action === 'modify') {
        if (!$row) throw new ApiError(404, "not on server: $path");
        if (!empty($f['old_sha']) && $f['old_sha'] !== $row['sha']) throw new ApiError(409, "server changed, re-pull: $path");
        $old = file_content_at((int)$row['version_id']);
        $new = null; $patchErr = '';
        if (!empty($f['diff'])) {
            $res = apply_unified_diff((string)$old, parse_unified_diff($f['diff']));
            if ($res['ok']) $new = $res['text']; else $patchErr = $res['error'];
        }
        if ($new === null && !empty($f['content_b64'])) $new = b64d($f['content_b64']);
        if ($new === null) throw new ApiError(400, "patch failed for $path ($patchErr) and no content_b64 fallback");
        if (strlen($new) > MAX_FILE_BYTES) throw new ApiError(413, "too large: $path");
        $sha = hash('sha256', $new);
        if (!empty($f['new_sha']) && $f['new_sha'] !== $sha) throw new ApiError(400, "result hash mismatch: $path");
        $diffStore = !empty($f['diff']) ? $f['diff'] : make_unified_diff((string)$old, $new, $path);
        $vid = store_version($repo['id'], $commitHash, $path, 'modify', $new, $diffStore, $sha, strlen($new));
        upsert_file($repo['id'], $path, $vid, $sha, strlen($new));
        return $path;
    }

    if ($action === 'delete') {
        if (!$row) throw new ApiError(404, "not on server: $path");
        store_version($repo['id'], $commitHash, $path, 'delete', null, null, null, null);
        q('DELETE FROM files WHERE id = ?', [$row['id']]);
        return $path;
    }

    throw new ApiError(400, "unknown action: $action (use create|modify|delete)");
}

function api_push(?array $u): void {
    if (!$u) api_err(401, 'auth required');
    $body = file_get_contents('php://input', false, null, 0, MAX_PUSH_BYTES + 1);
    if ($body === false || strlen($body) > MAX_PUSH_BYTES) api_err(413, 'payload too large');
    $p = json_decode($body, true);
    if (!is_array($p)) api_err(400, 'invalid JSON');
    try {
        $repo = require_repo((string)($p['repo'] ?? ''), $u, 'push');
        $files = $p['files'] ?? [];
        if (!is_array($files) || !$files) throw new ApiError(400, 'no files in push');
        if (count($files) > 5000) throw new ApiError(400, 'too many files in one push');
        $head = $repo['head_commit'];
        $base = $p['base_commit'] ?? null;
        if ($base !== null && $base !== '' && $base !== $head) {
            throw new ApiError(409, 'base mismatch: server head is ' . ($head ?? 'null') . ' — pull and retry');
        }
        $message = str_cut(trim((string)($p['message'] ?? '')), 1000);
        if ($message === '') $message = 'update';
        $commitHash = bin2hex(random_bytes(20));
        db()->beginTransaction();
        try {
            q('INSERT INTO commits (repo_id,hash,parent,user_id,message,created_at) VALUES (?,?,?,?,?,?)',
              [$repo['id'], $commitHash, $head, $u['id'], $message, time()]);
            $applied = [];
            foreach ($files as $f) {
                if (!is_array($f)) throw new ApiError(400, 'bad file entry');
                $applied[] = apply_push_file($repo, $f, $commitHash);
            }
            q('UPDATE repos SET head_commit = ?, updated_at = ? WHERE id = ?', [$commitHash, time(), $repo['id']]);
            db()->commit();
            api_out(['ok' => true, 'commit' => $commitHash, 'applied' => $applied]);
        } catch (Throwable $e) {
            db()->rollBack();
            throw $e;
        }
    } catch (ApiError $e) {
        api_err($e->code, $e->getMessage());
    }
}

function api_pull(?array $u): void {
    if (!$u) api_err(401, 'auth required');
    try {
        $repo = require_repo((string)($_GET['repo'] ?? ''), $u, 'view');
        $base = $_GET['base'] ?? null;
        $head = $repo['head_commit'];
        $repoFull = $repo['owner'] . '/' . $repo['name'];
        if ($head === null || $base === $head) {
            api_out(['ok' => true, 'repo' => $repoFull, 'base' => $base, 'head' => $head, 'snapshot' => false, 'commits' => [], 'changes' => []]);
        }
        $baseCommit = null;
        if ($base !== null && $base !== '') {
            $baseCommit = one('SELECT * FROM commits WHERE repo_id = ? AND hash = ?', [$repo['id'], $base]);
        }
        $chain = $baseCommit
            ? all('SELECT c.*, u.username AS author FROM commits c LEFT JOIN users u ON u.id=c.user_id WHERE c.repo_id=? AND c.id > ? ORDER BY c.id DESC', [$repo['id'], $baseCommit['id']])
            : all('SELECT c.*, u.username AS author FROM commits c LEFT JOIN users u ON u.id=c.user_id WHERE c.repo_id=? ORDER BY c.id DESC', [$repo['id']]);
        if (!$chain) {
            api_out(['ok' => true, 'repo' => $repoFull, 'base' => $base, 'head' => $head, 'snapshot' => false, 'commits' => [], 'changes' => []]);
        }
        $snapshot = !$baseCommit || count($chain) > 1000;
        $changes = [];
        if ($snapshot) {
            foreach (all('SELECT f.*, fv.content FROM files f JOIN file_versions fv ON fv.id=f.version_id WHERE f.repo_id=? ORDER BY f.path', [$repo['id']]) as $fr) {
                $changes[] = ['action' => 'create', 'path' => $fr['path'], 'content_b64' => base64_encode(dec_data($fr['content'])), 'new_sha' => $fr['sha']];
            }
        } else {
            $hashes = array_column($chain, 'hash');
            $ph = implode(',', array_fill(0, count($hashes), '?'));
            $paths = all("SELECT DISTINCT path FROM file_versions WHERE repo_id = ? AND commit_hash IN ($ph)", array_merge([$repo['id']], $hashes));
            foreach ($paths as $pr) {
                $path = $pr['path'];
                $cur = one('SELECT f.*, fv.content AS cur_content FROM files f JOIN file_versions fv ON fv.id=f.version_id WHERE f.repo_id=? AND f.path=?', [$repo['id'], $path]);
                $oldV = one('SELECT fv.* FROM file_versions fv JOIN commits c ON c.hash=fv.commit_hash
                             WHERE fv.repo_id=? AND fv.path=? AND c.id <= ? ORDER BY c.id DESC, fv.id DESC LIMIT 1',
                            [$repo['id'], $path, $baseCommit['id']]);
                if ($cur === null) {
                    if ($oldV !== null) $changes[] = ['action' => 'delete', 'path' => $path];
                } elseif ($oldV === null || $oldV['content'] === null) {
                    $changes[] = ['action' => 'create', 'path' => $path, 'content_b64' => base64_encode(dec_data($cur['cur_content'])), 'new_sha' => $cur['sha']];
                } else {
                    $oldC = dec_data($oldV['content']);
                    $newC = dec_data($cur['cur_content']);
                    if ($oldC === $newC) continue;
                    if (is_binary($oldC) || is_binary($newC) || strlen($newC) > MAX_FILE_BYTES) {
                        $changes[] = ['action' => 'create', 'path' => $path, 'content_b64' => base64_encode($newC), 'new_sha' => $cur['sha']];
                    } else {
                        $changes[] = ['action' => 'modify', 'path' => $path, 'diff' => make_unified_diff($oldC, $newC, $path), 'new_sha' => $cur['sha']];
                    }
                }
            }
        }
        api_out([
            'ok' => true, 'repo' => $repoFull, 'base' => $base, 'head' => $head, 'snapshot' => $snapshot,
            'commits' => array_map(function ($c) {
                return ['hash' => $c['hash'], 'message' => $c['message'], 'author' => $c['author'], 'time' => (int)$c['created_at']];
            }, array_reverse($chain)),
            'changes' => $changes,
        ]);
    } catch (ApiError $e) { api_err($e->code, $e->getMessage()); }
}

function api_manifest(?array $u): void {
    if (!$u) api_err(401, 'auth required');
    try {
        $repo = require_repo((string)($_GET['repo'] ?? ''), $u, 'view');
        $files = [];
        foreach (all('SELECT path, sha, size FROM files WHERE repo_id = ? ORDER BY path', [$repo['id']]) as $f) {
            $files[] = ['path' => $f['path'], 'sha' => $f['sha'], 'size' => (int)$f['size']];
        }
        api_out(['ok' => true, 'repo' => $repo['owner'] . '/' . $repo['name'], 'head' => $repo['head_commit'], 'files' => $files]);
    } catch (ApiError $e) { api_err($e->code, $e->getMessage()); }
}

function api_serve_file(?array $u): void {
    if (!$u) api_err(401, 'auth required');
    try {
        $repo = require_repo((string)($_GET['repo'] ?? ''), $u, 'view');
        $path = normalize_path($_GET['path'] ?? '');
        $f = one('SELECT * FROM files WHERE repo_id = ? AND path = ?', [$repo['id'], $path]);
        if (!$f) api_err(404, 'file not found');
        $content = file_content_at((int)$f['version_id']);
        header('Content-Type: application/octet-stream');
        header('X-File-SHA256: ' . $f['sha']);
        echo $content;
        exit;
    } catch (ApiError $e) { api_err($e->code, $e->getMessage()); }
}

function api_commit(?array $u): void {
    if (!$u) api_err(401, 'auth required');
    try {
        $repo = require_repo((string)($_GET['repo'] ?? ''), $u, 'view');
        $c = one('SELECT c.*, u.username AS author FROM commits c LEFT JOIN users u ON u.id=c.user_id WHERE c.repo_id=? AND c.hash=?',
                 [$repo['id'], $_GET['hash'] ?? '']);
        if (!$c) api_err(404, 'commit not found');
        $files = [];
        foreach (all('SELECT * FROM file_versions WHERE repo_id=? AND commit_hash=? ORDER BY path', [$repo['id'], $c['hash']]) as $v) {
            $files[] = ['path' => $v['path'], 'action' => $v['action'],
                        'diff' => $v['diff'] !== null ? dec_data($v['diff']) : null];
        }
        api_out(['ok' => true, 'commit' => ['hash' => $c['hash'], 'parent' => $c['parent'], 'message' => $c['message'],
                 'author' => $c['author'], 'time' => (int)$c['created_at']], 'files' => $files]);
    } catch (ApiError $e) { api_err($e->code, $e->getMessage()); }
}

function api_create_repo(?array $u): void {
    if (!$u) api_err(401, 'auth required');
    $body = file_get_contents('php://input', false, null, 0, 65536);
    $p = json_decode((string)$body, true);
    if (!is_array($p)) api_err(400, 'invalid JSON');
    $name = trim((string)($p['name'] ?? ''));
    if (!preg_match('/^[A-Za-z0-9._-]{1,64}$/', $name)) api_err(400, 'invalid name');
    try {
        q('INSERT INTO repos (owner_id,name,description,is_private,created_at,updated_at) VALUES (?,?,?,?,?,?)',
          [$u['id'], $name, str_cut(trim((string)($p['description'] ?? '')), 300), !empty($p['private']) ? 1 : 0, time(), time()]);
    } catch (Exception $ex) { api_err(409, 'repository already exists'); }
    api_out(['ok' => true, 'repo' => $u['username'] . '/' . $name]);
}

function api_list_repos(?array $u): void {
    if (!$u) api_err(401, 'auth required');
    $rows = $u['role'] === 'admin'
        ? all('SELECT r.*, u.username AS owner FROM repos r JOIN users u ON u.id=r.owner_id ORDER BY r.updated_at DESC')
        : all('SELECT r.*, u.username AS owner FROM repos r JOIN users u ON u.id=r.owner_id WHERE r.owner_id=? ORDER BY r.updated_at DESC', [$u['id']]);
    api_out(['ok' => true, 'repos' => array_map(function ($r) {
        return ['repo' => $r['owner'] . '/' . $r['name'], 'head' => $r['head_commit'],
                'private' => (bool)$r['is_private'], 'description' => $r['description'], 'updated_at' => (int)$r['updated_at']];
    }, $rows)]);
}

function run_api(): void {
    security_headers();
    $a = $_GET['a'] ?? 'hello';
    if ($a === 'hello') {
        $u = api_user();
        api_out(['ok' => true, 'server' => SITE_NAME, 'time' => time(), 'auth' => $u ? ['username' => $u['username']] : null]);
    }
    if ($a === 'push') { api_push(api_user()); return; }
    switch ($a) {
        case 'repos':       api_list_repos(api_user()); break;
        case 'create_repo': api_create_repo(api_user()); break;
        case 'manifest':    api_manifest(api_user()); break;
        case 'pull':        api_pull(api_user()); break;
        case 'file':        api_serve_file(api_user()); break;
        case 'commit':      api_commit(api_user()); break;
        default:            api_err(400, 'unknown action');
    }
}

/* ========================= FIRST-RUN INSTALLER ============================ */

function run_installer(): void {
    $err = '';
    if (is_post()) {
        csrf_check();
        $u = trim($_POST['username'] ?? ''); $p = $_POST['password'] ?? ''; $p2 = $_POST['password2'] ?? '';
        if (!preg_match('/^[A-Za-z0-9_-]{2,32}$/', $u)) $err = 'Username: 2-32 chars, letters, digits, - _';
        elseif (strlen($p) < 8) $err = 'Password must be at least 8 characters.';
        elseif ($p !== $p2) $err = 'Passwords do not match.';
        else {
            q('INSERT INTO users (username,email,pass_hash,api_key_hash,role,status,created_at) VALUES (?,?,?,?,?,?,?)',
              [$u, '', password_hash($p, PASSWORD_DEFAULT), hash('sha256', new_api_key()), 'admin', 'active', time()]);
            $admin = one('SELECT * FROM users WHERE username = ?', [$u]);
            login_user($admin);
            flash('Installed. Admin account created. Protect the data/ folder and note: your API key can be regenerated in Account settings.');
            redirect(url('home'));
        }
    }
    ?><!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Install · <?= e(SITE_NAME) ?></title><style><?= CSS ?></style></head><body>
<main class="wrap"><div class="panel narrow" style="margin-top:60px">
<h1><?= e(SITE_NAME) ?> installer</h1>
<p>Database initialized in <code>data/</code>. Create the first <strong>admin</strong> account:</p>
<?php if ($err): ?><div class="flash err"><?= e($err) ?></div><?php endif; ?>
<form method="post"><?= csrf_field() ?>
  <label>Username <input name="username" required pattern="[A-Za-z0-9_-]{2,32}"></label>
  <label>Password <input type="password" name="password" required minlength="8"></label>
  <label>Repeat password <input type="password" name="password2" required></label>
  <button class="btn" type="submit">Create admin</button>
</form>
<p class="muted">This screen disappears automatically once an account exists.</p>
</div></main></body></html><?php
    exit;
}

/* ========================= WEB ACTIONS ==================================== */

function post_or_view(string $postFn, string $viewFn): void { if (is_post()) $postFn(); else $viewFn(); }

function do_login(): void {
    if (!throttle_ok(client_ip())) { flash('Too many attempts. Try again later.', 'err'); redirect(url('login')); }
    $u = one('SELECT * FROM users WHERE username = ?', [trim($_POST['username'] ?? '')]);
    if ($u && $u['status'] === 'active' && password_verify($_POST['password'] ?? '', $u['pass_hash'])) {
        login_user($u); flash('Welcome back, ' . $u['username'] . '!'); redirect(url('home'));
    }
    throttle_hit(client_ip());
    flash('Invalid username or password.', 'err'); redirect(url('login'));
}

function do_register(): void {
    if (setting('registration_open') !== '1') { flash('Registration is disabled.', 'err'); redirect(url('login')); }
    $username = trim($_POST['username'] ?? ''); $email = trim($_POST['email'] ?? '');
    $pass = $_POST['password'] ?? ''; $pass2 = $_POST['password2'] ?? '';
    $err = '';
    if (!preg_match('/^[A-Za-z0-9_-]{2,32}$/', $username)) $err = 'Username: 2-32 chars, letters, digits, - _';
    elseif (strlen($pass) < 8) $err = 'Password must be at least 8 characters.';
    elseif ($pass !== $pass2) $err = 'Passwords do not match.';
    elseif (val('SELECT COUNT(*) FROM users WHERE username = ?', [$username])) $err = 'Username already taken.';
    if ($err) { flash($err, 'err'); redirect(url('register')); }
    $key = new_api_key();
    q('INSERT INTO users (username,email,pass_hash,api_key_hash,role,status,created_at) VALUES (?,?,?,?,?,?,?)',
      [$username, $email, password_hash($pass, PASSWORD_DEFAULT), hash('sha256', $key), 'user', 'active', time()]);
    $u = one('SELECT * FROM users WHERE username = ?', [$username]);
    login_user($u);
    flash('Account created. Your API key (save it now, shown once): ' . $key);
    redirect(url('settings'));
}

function do_create_repo(): void {
    $u = current_user();
    $name = trim($_POST['name'] ?? ''); $desc = trim($_POST['description'] ?? '');
    $priv = !empty($_POST['private']) ? 1 : 0;
    if (!preg_match('/^[A-Za-z0-9._-]{1,64}$/', $name) || $name === '.' || $name === '..') {
        flash('Invalid repository name.', 'err'); redirect(url('new'));
    }
    try {
        q('INSERT INTO repos (owner_id,name,description,is_private,created_at,updated_at) VALUES (?,?,?,?,?,?)',
          [$u['id'], $name, str_cut($desc, 300), $priv, time(), time()]);
    } catch (Exception $ex) { flash('You already have a repository with that name.', 'err'); redirect(url('new')); }
    flash('Repository created. Point your client at it to push.');
    redirect(url('repo', ['name' => $u['username'] . '/' . $name]));
}

function do_repo_toggle(): void {
    $repo = resolve_repo($_POST['name'] ?? '');
    $u = current_user();
    if (!$repo || !can_push($repo, $u)) redirect(url('home'));
    q('UPDATE repos SET is_private = 1 - is_private WHERE id = ?', [$repo['id']]);
    redirect(url('repo', ['name' => $repo['owner'] . '/' . $repo['name']]));
}

function do_repo_delete(): void {
    $repo = resolve_repo($_POST['name'] ?? '');
    $u = current_user();
    if (!$repo || !can_push($repo, $u)) redirect(url('home'));
    q('DELETE FROM repos WHERE id = ?', [$repo['id']]);
    flash('Repository deleted.');
    redirect(url('home'));
}

function do_settings(): void {
    $u = current_user();
    $act = $_POST['act'] ?? '';
    if ($act === 'password') {
        $cur = $_POST['current'] ?? ''; $new = $_POST['new'] ?? ''; $new2 = $_POST['new2'] ?? '';
        if (!password_verify($cur, $u['pass_hash'])) flash('Current password is wrong.', 'err');
        elseif (strlen($new) < 8) flash('New password too short (min 8).', 'err');
        elseif ($new !== $new2) flash('New passwords do not match.', 'err');
        else { q('UPDATE users SET pass_hash = ? WHERE id = ?', [password_hash($new, PASSWORD_DEFAULT), $u['id']]); flash('Password changed.'); }
    } elseif ($act === 'apikey') {
        $key = new_api_key();
        q('UPDATE users SET api_key_hash = ? WHERE id = ?', [hash('sha256', $key), $u['id']]);
        flash('New API key (save it now, shown once): ' . $key);
    }
    redirect(url('settings'));
}

function do_admin_save(): void {
    $act = $_POST['act'] ?? '';
    if ($act === 'settings') {
        q('INSERT INTO settings (key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
          ['registration_open', !empty($_POST['registration_open']) ? '1' : '0']);
        q('INSERT INTO settings (key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
          ['notice', trim($_POST['notice'] ?? '')]);
        flash('Settings saved.');
    } elseif (in_array($act, ['user_role', 'user_status', 'user_delete', 'user_passreset'], true)) {
        $id = (int)($_POST['id'] ?? 0); $me = current_user();
        $target = one('SELECT * FROM users WHERE id = ?', [$id]);
        if (!$target) redirect(url('admin_users'));
        if ($act === 'user_role' && $id !== (int)$me['id']) {
            q('UPDATE users SET role = ? WHERE id = ?', [$target['role'] === 'admin' ? 'user' : 'admin', $id]);
        } elseif ($act === 'user_status') {
            q('UPDATE users SET status = ? WHERE id = ?', [$target['status'] === 'active' ? 'disabled' : 'active', $id]);
        } elseif ($act === 'user_delete' && $id !== (int)$me['id']) {
            q('DELETE FROM users WHERE id = ?', [$id]);
            flash('User and all their repositories deleted.');
        } elseif ($act === 'user_passreset') {
            $tmp = bin2hex(random_bytes(6));
            q('UPDATE users SET pass_hash = ? WHERE id = ?', [password_hash($tmp, PASSWORD_DEFAULT), $id]);
            flash('Temporary password for ' . $target['username'] . ': ' . $tmp);
        }
    } elseif ($act === 'repo_delete' || $act === 'repo_private') {
        $id = (int)($_POST['id'] ?? 0);
        if ($act === 'repo_delete') q('DELETE FROM repos WHERE id = ?', [$id]);
        else q('UPDATE repos SET is_private = 1 - is_private WHERE id = ?', [$id]);
    }
    redirect(url($_POST['back'] ?? 'admin'));
}

/* ========================= WEB VIEWS ====================================== */

function page_head(string $title = ''): void {
    $u = current_user();
    ?><!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title><?= e($title !== '' ? $title . ' · ' . SITE_NAME : SITE_NAME) ?></title>
<style><?= CSS ?></style></head><body>
<nav class="topbar"><div class="wrap navrow">
  <a class="brand" href="?r=home">&#9670; <?= e(SITE_NAME) ?></a>
  <form class="navsearch" action="" method="get">
    <input type="hidden" name="r" value="search">
    <input type="text" name="q" placeholder="Search code&hellip;" value="<?= e($_GET['q'] ?? '') ?>">
  </form>
  <span class="navlinks">
  <?php if ($u): ?>
    <a href="?r=new">+ New repository</a>
    <?php if ($u['role'] === 'admin'): ?><a href="?r=admin">Admin</a><?php endif; ?>
    <a href="?r=settings"><?= e($u['username']) ?></a>
    <form method="post" action="?r=logout" class="inline"><?= csrf_field() ?><button class="linklike" type="submit">Log out</button></form>
  <?php else: ?>
    <a href="?r=login">Log in</a>
    <?php if (setting('registration_open') === '1'): ?><a href="?r=register">Register</a><?php endif; ?>
  <?php endif; ?>
  </span>
</div></nav>
<main class="wrap">
<?php
    $n = setting('notice');
    if ($n !== '') echo '<div class="notice">' . nl2br(e($n)) . '</div>';
    foreach (flashes() as [$type, $msg]) echo '<div class="flash ' . e($type) . '">' . e($msg) . '</div>';
}

function page_foot(): void { echo '</main><footer class="wrap foot">' . e(SITE_NAME) . ' &middot; encrypted source hosting</footer></body></html>'; }

function not_found(): void { http_response_code(404); page_head('Not found'); echo '<div class="panel"><h2>404</h2><p>Not found, or you do not have access.</p></div>'; page_foot(); exit; }

function repo_card(array $r): void {
    $st = repo_stats((int)$r['id']);
    $full = $r['owner'] . '/' . $r['name'];
    echo '<div class="card"><div class="cardhead"><a href="' . e(url('repo', ['name' => $full])) . '">' . e($full) . '</a>'
       . ($r['is_private'] ? ' <span class="badge">private</span>' : '') . '</div>'
       . '<div class="desc">' . e($r['description'] ?: '') . '</div>'
       . '<div class="meta">' . $st['files'] . ' files &middot; ' . $st['commits'] . ' commits &middot; ' . fmt_bytes($st['bytes'])
       . ' &middot; updated ' . timeago((int)$r['updated_at']) . '</div></div>';
}

function view_home(): void {
    $u = current_user();
    page_head();
    echo '<h1>Repositories</h1>';
    if ($u) {
        $mine = all('SELECT r.*, u.username AS owner FROM repos r JOIN users u ON u.id=r.owner_id
                     WHERE r.owner_id = ? OR (? = 1) ORDER BY r.updated_at DESC', [$u['id'], $u['role'] === 'admin' ? 1 : 0]);
        echo '<h2 class="sub">Yours' . ($u['role'] === 'admin' ? ' + all (admin)' : '') . '</h2><div class="grid">';
        if (!$mine) echo '<div class="panel">No repositories yet. <a href="?r=new">Create one</a>.</div>';
        foreach ($mine as $r) repo_card($r);
        echo '</div>';
    }
    $pub = all('SELECT r.*, u.username AS owner FROM repos r JOIN users u ON u.id=r.owner_id
                WHERE r.is_private = 0 ORDER BY r.updated_at DESC LIMIT 30');
    echo '<h2 class="sub">Public</h2><div class="grid">';
    if (!$pub) echo '<div class="panel">Nothing public yet.</div>';
    foreach ($pub as $r) repo_card($r);
    echo '</div>';
    page_foot();
}

function view_login(): void {
    page_head('Log in');
    echo '<div class="panel narrow"><h1>Log in</h1><form method="post" action="?r=login">' . csrf_field()
       . '<label>Username <input name="username" required autofocus></label>'
       . '<label>Password <input type="password" name="password" required></label>'
       . '<button class="btn" type="submit">Log in</button></form></div>';
    page_foot();
}

function view_register(): void {
    if (setting('registration_open') !== '1') { flash('Registration is disabled.', 'err'); redirect(url('login')); }
    page_head('Register');
    echo '<div class="panel narrow"><h1>Create account</h1><form method="post" action="?r=register">' . csrf_field()
       . '<label>Username <input name="username" required pattern="[A-Za-z0-9_-]{2,32}"></label>'
       . '<label>Email (optional) <input type="email" name="email"></label>'
       . '<label>Password <input type="password" name="password" required minlength="8"></label>'
       . '<label>Repeat password <input type="password" name="password2" required></label>'
       . '<button class="btn" type="submit">Register</button></form></div>';
    page_foot();
}

function view_new_repo(): void {
    page_head('New repository');
    echo '<div class="panel narrow"><h1>New repository</h1><form method="post" action="?r=repo_create">' . csrf_field()
       . '<label>Name <input name="name" required pattern="[A-Za-z0-9._-]{1,64}"></label>'
       . '<label>Description <input name="description" maxlength="300"></label>'
       . '<label class="chk"><input type="checkbox" name="private" value="1"> Private</label>'
       . '<button class="btn" type="submit">Create</button></form></div>';
    page_foot();
}

function breadcrumbs(string $owner, string $name, string $path): void {
    echo '<div class="crumbs"><a href="' . e(url('repo', ['name' => "$owner/$name"])) . '">' . e($owner . '/' . $name) . '</a>';
    if ($path !== '') {
        $acc = '';
        foreach (explode('/', $path) as $seg) {
            $acc = $acc === '' ? $seg : $acc . '/' . $seg;
            echo ' / <a href="' . e(url('repo', ['name' => "$owner/$name", 'path' => $acc])) . '">' . e($seg) . '</a>';
        }
    }
    echo '</div>';
}

function view_repo(): void {
    $repo = resolve_repo($_GET['name'] ?? '');
    if (!$repo) not_found();
    $u = current_user();
    if (!can_view($repo, $u)) not_found();
    $full = $repo['owner'] . '/' . $repo['name'];
    $path = normalize_path($_GET['path'] ?? '');
    $rows = all('SELECT path,size,sha,version_id FROM files WHERE repo_id = ? ORDER BY path COLLATE NOCASE', [$repo['id']]);
    $fileRow = null;
    foreach ($rows as $fr) if ($fr['path'] === $path) { $fileRow = $fr; break; }

    page_head($full);
    echo '<div class="repohead"><h1>' . e($full) . ($repo['is_private'] ? ' <span class="badge">private</span>' : '') . '</h1>';
    if ($repo['description'] !== '') echo '<div class="desc">' . e($repo['description']) . '</div>';
    echo '<div class="repoactions">'
       . '<a class="btn small" href="' . e(url('history', ['name' => $full])) . '">History</a> '
       . '<a class="btn small" href="' . e(url('search', ['name' => $full])) . '">Search</a> ';
    if (can_push($repo, $u)) {
        echo '<form method="post" action="?r=repo_toggle" class="inline">' . csrf_field()
           . '<input type="hidden" name="name" value="' . e($full) . '">'
           . '<button class="btn small" type="submit">' . ($repo['is_private'] ? 'Make public' : 'Make private') . '</button></form> '
           . '<form method="post" action="?r=repo_delete" class="inline" onsubmit="return confirm(\'Delete repository and ALL data?\')">' . csrf_field()
           . '<input type="hidden" name="name" value="' . e($full) . '">'
           . '<button class="btn small danger" type="submit">Delete</button></form>';
    }
    echo '</div>';
    $st = repo_stats((int)$repo['id']);
    echo '<div class="meta">' . $st['files'] . ' files &middot; ' . $st['commits'] . ' commits &middot; ' . fmt_bytes($st['bytes'])
       . ' &middot; head <code>' . e(substr((string)$repo['head_commit'], 0, 10)) . '</code></div>';
    echo '<details class="clonebox"><summary>Client connection</summary><pre>Server URL : ' . e(api_base_url())
       . "\nAPI style  : " . e(api_base_url()) . "?a=manifest&amp;repo=" . e($full)
       . "\nRepository : " . e($full) . "\nAuth       : your username + API key (Account settings)</pre></details>";
    echo '</div>';

    breadcrumbs($repo['owner'], $repo['name'], $path);

    if ($fileRow !== null) {
        render_file($fileRow, $path, $full);
    } else {
        render_dir($rows, $path, $full);
        if ($path === '') render_readme($repo, $rows);
    }
    page_foot();
}

function render_dir(array $rows, string $path, string $full): void {
    $prefix = $path === '' ? '' : $path . '/';
    $dirs = []; $files = [];
    foreach ($rows as $fr) {
        if ($prefix !== '' && strpos($fr['path'], $prefix) !== 0) continue;
        $rest = substr($fr['path'], strlen($prefix));
        if ($rest === '') continue;
        $seg = explode('/', $rest, 2);
        if (count($seg) === 2) $dirs[$seg[0]] = true; else $files[$fr['path']] = $fr;
    }
    echo '<div class="panel pad0"><table class="list"><tbody>';
    if ($path !== '') {
        $up = dirname($path); if ($up === '.') $up = '';
        echo '<tr><td colspan="3"><a href="' . e(url('repo', ['name' => $full, 'path' => $up])) . '">..</a></td></tr>';
    }
    foreach (array_keys($dirs) as $d) {
        $p = $prefix . $d;
        echo '<tr><td class="icon">&#128193;</td><td><a href="' . e(url('repo', ['name' => $full, 'path' => $p])) . '">' . e($d) . '/</a></td><td></td></tr>';
    }
    foreach ($files as $fp => $fr) {
        echo '<tr><td class="icon">&#128196;</td><td><a href="' . e(url('repo', ['name' => $full, 'path' => $fp])) . '">' . e(basename($fp)) . '</a></td>'
           . '<td class="num">' . fmt_bytes((int)$fr['size']) . '</td></tr>';
    }
    if (!$dirs && !$files) echo '<tr><td colspan="3" class="muted">Empty repository. Push via the API to add files.</td></tr>';
    echo '</tbody></table></div>';
}

function render_readme(array $repo, array $rows): void {
    foreach (['README.md', 'README', 'readme.md', 'README.txt'] as $cand) {
        foreach ($rows as $fr) if ($fr['path'] === $cand) {
            $c = file_content_at((int)$fr['version_id']);
            if ($c !== null && !is_binary($c)) {
                echo '<div class="panel"><h2 class="sub">README</h2><pre class="readme">' . e($c) . '</pre></div>';
            }
            return;
        }
    }
}

function render_file(array $fileRow, string $path, string $full): void {
    $content = file_content_at((int)$fileRow['version_id']);
    if ($content === null) { echo '<div class="panel">File content unavailable.</div>'; return; }
    echo '<div class="filemeta"><a class="btn small" href="' . e(url('raw', ['name' => $full, 'path' => $path])) . '">Raw</a> '
       . '<a class="btn small" href="' . e(url('history', ['name' => $full, 'path' => $path])) . '">File history</a> '
       . '<span class="meta">' . fmt_bytes((int)$fileRow['size']) . ' &middot; sha256 <code>' . e(substr((string)$fileRow['sha'], 0, 16)) . '&hellip;</code></span></div>';
    if (is_binary($content)) { echo '<div class="panel muted">Binary file &mdash; use Raw to download.</div>'; return; }
    if (strlen($content) > 1048576) { echo '<div class="panel muted">File too large to display &mdash; use Raw.</div>'; return; }
    $lines = explode("\n", $content);
    echo '<div class="panel pad0"><table class="code"><tbody>';
    $n = count($lines);
    for ($i = 0; $i < $n; $i++) {
        echo '<tr><td class="ln">' . ($i + 1) . '</td><td class="lc">' . e($lines[$i]) . '</td></tr>';
    }
    echo '</tbody></table></div>';
}

function serve_raw(): void {
    $repo = resolve_repo($_GET['name'] ?? '');
    if (!$repo || !can_view($repo, current_user())) not_found();
    $path = normalize_path($_GET['path'] ?? '');
    $f = one('SELECT * FROM files WHERE repo_id = ? AND path = ?', [$repo['id'], $path]);
    if (!$f) not_found();
    $content = file_content_at((int)$f['version_id']);
    if ($content === null) not_found();
    header('Content-Type: ' . (is_binary($content) ? 'application/octet-stream' : 'text/plain; charset=utf-8'));
    header('Content-Disposition: inline; filename="' . basename($path) . '"');
    header('Content-Length: ' . strlen($content));
    echo $content;
    exit;
}

function view_history(): void {
    $repo = resolve_repo($_GET['name'] ?? '');
    if (!$repo || !can_view($repo, current_user())) not_found();
    $full = $repo['owner'] . '/' . $repo['name'];
    $path = normalize_path($_GET['path'] ?? '');
    page_head('History · ' . $full);
    breadcrumbs($repo['owner'], $repo['name'], $path);
    echo '<div class="panel pad0"><table class="list"><tbody>';
    $rows = [];
    if ($path !== '') {
        $rows = all('SELECT fv.id, fv.action, fv.created_at, c.hash, c.message, u.username
                     FROM file_versions fv JOIN commits c ON c.hash = fv.commit_hash
                     LEFT JOIN users u ON u.id = c.user_id
                     WHERE fv.repo_id = ? AND fv.path = ? ORDER BY fv.id DESC LIMIT 200', [$repo['id'], $path]);
        echo '<tr><th colspan="4">History of ' . e($path) . '</th></tr>';
        foreach ($rows as $v) {
            echo '<tr><td><a href="' . e(url('commit', ['name' => $full, 'hash' => $v['hash']])) . '"><code>' . e(substr($v['hash'], 0, 8)) . '</code></a></td>'
               . '<td>' . e($v['message']) . '</td><td>' . e($v['username'] ?? '?') . '</td>'
               . '<td class="num">' . timeago((int)$v['created_at']) . ' <span class="badge">' . e($v['action']) . '</span></td></tr>';
        }
    } else {
        $rows = all('SELECT c.*, u.username FROM commits c LEFT JOIN users u ON u.id = c.user_id
                     WHERE c.repo_id = ? ORDER BY c.id DESC LIMIT 200', [$repo['id']]);
        echo '<tr><th colspan="4">Commits</th></tr>';
        foreach ($rows as $c) {
            echo '<tr><td><a href="' . e(url('commit', ['name' => $full, 'hash' => $c['hash']])) . '"><code>' . e(substr($c['hash'], 0, 8)) . '</code></a></td>'
               . '<td>' . e($c['message']) . '</td><td>' . e($c['username'] ?? '?') . '</td>'
               . '<td class="num">' . timeago((int)$c['created_at']) . '</td></tr>';
        }
    }
    if (!$rows) echo '<tr><td class="muted">No commits yet.</td></tr>';
    echo '</tbody></table></div>';
    page_foot();
}

function diff_html(?string $diffText): string {
    $hunks = parse_unified_diff((string)$diffText);
    $h = '';
    foreach ($hunks as $hk) {
        $h .= '<div class="hunkhead">@@ -' . $hk['old_start'] . ',' . $hk['old_count'] . ' +' . $hk['new_start'] . ',' . $hk['new_count'] . ' @@</div>';
        $h .= '<table class="hunk"><tbody>';
        $ol = $hk['old_count'] === 0 ? 0 : $hk['old_start'];
        $nl = $hk['new_count'] === 0 ? 0 : $hk['new_start'];
        foreach ($hk['lines'] as [$t, $l]) {
            if ($t === ' ') { $h .= '<tr><td class="ln">' . $ol++ . '</td><td class="ln">' . $nl++ . '</td><td class="lctx"> </td><td class="lc">' . e($l) . '</td></tr>'; }
            elseif ($t === '-') { $h .= '<tr><td class="ln">' . $ol++ . '</td><td class="ln"></td><td class="ldel">-</td><td class="lc delbg">' . e($l) . '</td></tr>'; }
            else { $h .= '<tr><td class="ln"></td><td class="ln">' . $nl++ . '</td><td class="ladd">+</td><td class="lc addbg">' . e($l) . '</td></tr>'; }
        }
        $h .= '</tbody></table>';
    }
    return $h === '' ? '<div class="muted pad">No changes.</div>' : $h;
}

function content_block(string $content, string $cls): string {
    $h = '<table class="hunk"><tbody>';
    $i = 1;
    foreach (explode("\n", $content) as $l) {
        $h .= '<tr><td class="ln">' . ($cls === 'addbg' ? $i++ : '') . '</td><td class="lc ' . $cls . '">' . e($l) . '</td></tr>';
    }
    return $h . '</tbody></table>';
}

function view_commit(): void {
    $repo = resolve_repo($_GET['name'] ?? '');
    if (!$repo || !can_view($repo, current_user())) not_found();
    $full = $repo['owner'] . '/' . $repo['name'];
    $c = one('SELECT c.*, u.username FROM commits c LEFT JOIN users u ON u.id = c.user_id WHERE c.repo_id = ? AND c.hash = ?',
             [$repo['id'], $_GET['hash'] ?? '']);
    if (!$c) not_found();
    page_head(substr($c['hash'], 0, 8) . ' · ' . $full);
    breadcrumbs($repo['owner'], $repo['name'], '');
    echo '<div class="panel"><h1><code>' . e(substr($c['hash'], 0, 10)) . '</code></h1>'
       . '<div>' . e($c['message']) . '</div>'
       . '<div class="meta">' . e($c['username'] ?? '?') . ' &middot; ' . date('Y-m-d H:i', (int)$c['created_at'])
       . ' &middot; parent <code>' . e(substr((string)$c['parent'], 0, 10)) . '</code></div></div>';
    $vers = all('SELECT * FROM file_versions WHERE repo_id = ? AND commit_hash = ? ORDER BY path', [$repo['id'], $c['hash']]);
    foreach ($vers as $v) {
        echo '<div class="panel pad0"><div class="filehead"><code>' . e($v['path']) . '</code> <span class="badge">' . e($v['action']) . '</span></div>';
        if ($v['action'] === 'delete') {
            $prev = one('SELECT content FROM file_versions WHERE repo_id = ? AND path = ? AND id < ? AND content IS NOT NULL ORDER BY id DESC LIMIT 1',
                        [$repo['id'], $v['path'], $v['id']]);
            echo $prev ? content_block(dec_data($prev['content']), 'delbg') : '<div class="muted pad">Deleted.</div>';
        } elseif ($v['diff'] !== null) {
            echo diff_html(dec_data($v['diff']));
        } else {
            echo content_block(dec_data($v['content']), 'addbg');
        }
        echo '</div>';
    }
    page_foot();
}

function highlight_line(string $line, string $qn): string {
    $pos = strpos(str_lower($line), $qn);
    if ($pos === false) return e($line);
    $len = strlen($qn);
    return e(substr($line, 0, $pos)) . '<mark>' . e(substr($line, $pos, $len)) . '</mark>' . e(substr($line, $pos + $len));
}

function view_search(): void {
    $q = trim((string)($_GET['q'] ?? ''));
    $only = $_GET['name'] ?? '';
    page_head('Search');
    echo '<h1>Search code</h1><form method="get" action="" class="searchbar">'
       . '<input type="hidden" name="r" value="search">'
       . ($only !== '' ? '<input type="hidden" name="name" value="' . e($only) . '">' : '')
       . '<input type="text" name="q" value="' . e($q) . '" autofocus> <button class="btn" type="submit">Search</button>'
       . ($only !== '' ? ' <span class="muted">in ' . e($only) . '</span>' : '')
       . '</form>';
    if ($q !== '') {
        $qn = str_lower($q);
        $u = current_user();
        if ($only !== '') {
            $repo = resolve_repo($only);
            $repos = ($repo && can_view($repo, $u)) ? [$repo] : [];
        } elseif ($u && $u['role'] === 'admin') {
            $repos = all('SELECT r.*, u.username AS owner FROM repos r JOIN users u ON u.id=r.owner_id ORDER BY r.updated_at DESC LIMIT 40');
        } elseif ($u) {
            $repos = all('SELECT r.*, u.username AS owner FROM repos r JOIN users u ON u.id=r.owner_id
                          WHERE r.is_private = 0 OR r.owner_id = ? ORDER BY r.updated_at DESC LIMIT 40', [$u['id']]);
        } else {
            $repos = all('SELECT r.*, u.username AS owner FROM repos r JOIN users u ON u.id=r.owner_id
                          WHERE r.is_private = 0 ORDER BY r.updated_at DESC LIMIT 40');
        }
        $hits = 0; $shown = 0;
        foreach ($repos as $rp) {
            $files = all('SELECT f.path, f.size, fv.content FROM files f JOIN file_versions fv ON fv.id = f.version_id
                          WHERE f.repo_id = ? AND f.size < 524288 ORDER BY f.path', [$rp['id']]);
            $repoHits = '';
            foreach ($files as $f) {
                $c = dec_data($f['content']);
                if ($c === '' || is_binary($c)) continue;
                $fileHits = '';
                foreach (explode("\n", $c) as $i => $line) {
                    if (strpos(str_lower($line), $qn) !== false) {
                        $hits++;
                        $fileHits .= '<tr><td class="ln">' . ($i + 1) . '</td><td class="lc">' . highlight_line($line, $qn) . '</td></tr>';
                        if ($hits >= 150) break;
                    }
                }
                if ($fileHits !== '') {
                    $shown++;
                    $repoHits .= '<div class="hit"><a href="' . e(url('repo', ['name' => $rp['owner'] . '/' . $rp['name'], 'path' => $f['path']])) . '"><code>'
                               . e($f['path']) . '</code></a><table class="code"><tbody>' . $fileHits . '</tbody></table></div>';
                }
                if ($hits >= 150) break;
            }
            if ($repoHits !== '') echo '<h2 class="sub">' . e($rp['owner'] . '/' . $rp['name']) . '</h2>' . $repoHits;
            if ($hits >= 150) { echo '<div class="muted">Result limit reached.</div>'; break; }
        }
        if ($shown === 0) echo '<div class="panel muted">No matches.</div>';
    }
    page_foot();
}

function view_settings(): void {
    $u = current_user();
    page_head('Settings');
    echo '<h1>Account settings</h1>'
       . '<div class="panel"><h2 class="sub">Client API</h2><p>Endpoint: <code>' . e(api_base_url()) . '?a=…</code><br>'
       . 'Username: <code>' . e($u['username']) . '</code><br>API key: <code>' . e(str_repeat('*', 12)) . '</code> (hidden; regenerate below)</p></div>'
       . '<div class="panel"><h2 class="sub">Change password</h2><form method="post" action="?r=settings">' . csrf_field()
       . '<input type="hidden" name="act" value="password">'
       . '<label>Current <input type="password" name="current" required></label>'
       . '<label>New <input type="password" name="new" required minlength="8"></label>'
       . '<label>Repeat new <input type="password" name="new2" required></label>'
       . '<button class="btn" type="submit">Change password</button></form></div>'
       . '<div class="panel"><h2 class="sub">API key</h2><form method="post" action="?r=settings" onsubmit="return confirm(\'Regenerate API key? Old key stops working.\')">'
       . csrf_field() . '<input type="hidden" name="act" value="apikey">'
       . '<button class="btn" type="submit">Regenerate API key</button></form></div>';
    page_foot();
}

/* ---- admin ---- */

function admin_tabs(string $cur): void {
    echo '<div class="tabs">'
       . '<a class="tab' . ($cur === 'overview' ? ' active' : '') . '" href="?r=admin">Overview</a>'
       . '<a class="tab' . ($cur === 'users' ? ' active' : '') . '" href="?r=admin_users">Users</a>'
       . '<a class="tab' . ($cur === 'repos' ? ' active' : '') . '" href="?r=admin_repos">Repositories</a></div>';
}

function view_admin(): void {
    page_head('Admin');
    admin_tabs('overview');
    $dbFile = DATA_DIR . '/vault.db';
    echo '<div class="stats">'
       . '<div class="stat"><div class="n">' . val('SELECT COUNT(*) FROM users') . '</div><div>users</div></div>'
       . '<div class="stat"><div class="n">' . val('SELECT COUNT(*) FROM repos') . '</div><div>repos</div></div>'
       . '<div class="stat"><div class="n">' . val('SELECT COUNT(*) FROM commits') . '</div><div>commits</div></div>'
       . '<div class="stat"><div class="n">' . val('SELECT COUNT(*) FROM files') . '</div><div>files</div></div>'
       . '<div class="stat"><div class="n">' . fmt_bytes((int)val('SELECT COALESCE(SUM(size),0) FROM files')) . '</div><div>stored</div></div>'
       . '<div class="stat"><div class="n">' . (is_file($dbFile) ? fmt_bytes(filesize($dbFile)) : '0') . '</div><div>db size</div></div>'
       . '</div>';
    echo '<div class="panel"><h2 class="sub">Site settings</h2><form method="post" action="?r=admin_save">' . csrf_field()
       . '<input type="hidden" name="act" value="settings"><input type="hidden" name="back" value="admin">'
       . '<label class="chk"><input type="checkbox" name="registration_open" value="1"' . (setting('registration_open') === '1' ? ' checked' : '') . '> Registration open</label>'
       . '<label>Notice (shown site-wide) <textarea name="notice" rows="3">' . e(setting('notice')) . '</textarea></label>'
       . '<button class="btn" type="submit">Save</button></form></div>';
    page_foot();
}

function act_form(string $act, int $id, string $label, string $back): string {
    return '<form method="post" action="?r=admin_save" class="inline">' . csrf_field()
         . '<input type="hidden" name="act" value="' . $act . '"><input type="hidden" name="id" value="' . $id . '">'
         . '<input type="hidden" name="back" value="' . $back . '">'
         . '<button class="mini" type="submit">' . $label . '</button></form>';
}

function view_admin_users(): void {
    page_head('Admin · Users');
    admin_tabs('users');
    $rows = all('SELECT u.*, (SELECT COUNT(*) FROM repos r WHERE r.owner_id = u.id) AS rc FROM users u ORDER BY u.id');
    echo '<div class="panel pad0"><table class="list"><tbody>'
       . '<tr><th>ID</th><th>User</th><th>Role</th><th>Status</th><th>Repos</th><th>Created</th><th>Actions</th></tr>';
    $me = current_user();
    foreach ($rows as $ur) {
        echo '<tr><td>' . $ur['id'] . '</td><td>' . e($ur['username']) . ' ' . ($ur['email'] !== '' ? '&lt;' . e($ur['email']) . '&gt;' : '') . '</td>'
           . '<td>' . e($ur['role']) . '</td><td>' . e($ur['status']) . '</td><td>' . $ur['rc'] . '</td>'
           . '<td>' . date('Y-m-d', (int)$ur['created_at']) . '</td><td>'
           . act_form('user_role', (int)$ur['id'], $ur['role'] === 'admin' ? 'demote' : 'make admin', 'admin_users')
           . act_form('user_status', (int)$ur['id'], $ur['status'] === 'active' ? 'disable' : 'enable', 'admin_users')
           . act_form('user_passreset', (int)$ur['id'], 'reset pw', 'admin_users');
        if ((int)$ur['id'] !== (int)$me['id']) {
            echo '<form method="post" action="?r=admin_save" class="inline" onsubmit="return confirm(\'Delete user and ALL their repos?\')">' . csrf_field()
               . '<input type="hidden" name="act" value="user_delete"><input type="hidden" name="id" value="' . $ur['id'] . '">'
               . '<input type="hidden" name="back" value="admin_users"><button class="mini danger" type="submit">delete</button></form>';
        }
        echo '</td></tr>';
    }
    echo '</tbody></table></div>';
    page_foot();
}

function view_admin_repos(): void {
    page_head('Admin · Repos');
    admin_tabs('repos');
    $rows = all('SELECT r.*, u.username AS owner FROM repos r JOIN users u ON u.id = r.owner_id ORDER BY r.updated_at DESC');
    echo '<div class="panel pad0"><table class="list"><tbody>'
       . '<tr><th>Repo</th><th>Owner</th><th>Visibility</th><th>Stats</th><th>Updated</th><th>Actions</th></tr>';
    foreach ($rows as $rp) {
        $st = repo_stats((int)$rp['id']);
        $full = $rp['owner'] . '/' . $rp['name'];
        echo '<tr><td><a href="' . e(url('repo', ['name' => $full])) . '">' . e($full) . '</a></td>'
           . '<td>' . e($rp['owner']) . '</td><td>' . ($rp['is_private'] ? 'private' : 'public') . '</td>'
           . '<td>' . $st['files'] . ' files, ' . fmt_bytes($st['bytes']) . '</td>'
           . '<td>' . timeago((int)$rp['updated_at']) . '</td><td>'
           . act_form('repo_private', (int)$rp['id'], 'toggle visibility', 'admin_repos')
           . '<form method="post" action="?r=admin_save" class="inline" onsubmit="return confirm(\'Delete repository?\')">' . csrf_field()
           . '<input type="hidden" name="act" value="repo_delete"><input type="hidden" name="id" value="' . $rp['id'] . '">'
           . '<input type="hidden" name="back" value="admin_repos"><button class="mini danger" type="submit">delete</button></form>'
           . '</td></tr>';
    }
    echo '</tbody></table></div>';
    page_foot();
}

/* ============================ DISPATCH ==================================== */

if (isset($_GET['a'])) {          // API mode: vault.php?a=push / manifest / pull / ...
    run_api();
    exit;
}

security_headers();
start_session();

if ((int)val('SELECT COUNT(*) FROM users') === 0) {   // first run
    run_installer();
}

$r = $_GET['r'] ?? 'home';
if (is_post()) csrf_check();

switch ($r) {
    case 'login':       post_or_view('do_login', 'view_login'); break;
    case 'register':    post_or_view('do_register', 'view_register'); break;
    case 'logout':      logout_user(); redirect(url('home')); break;
    case 'new':         require_login(); view_new_repo(); break;
    case 'repo_create': require_login(); if (is_post()) do_create_repo(); else redirect(url('new')); break;
    case 'repo':        view_repo(); break;
    case 'repo_toggle': require_login(); if (is_post()) do_repo_toggle(); else redirect(url('home')); break;
    case 'repo_delete': require_login(); if (is_post()) do_repo_delete(); else redirect(url('home')); break;
    case 'history':     view_history(); break;
    case 'commit':      view_commit(); break;
    case 'search':      view_search(); break;
    case 'raw':         serve_raw(); break;
    case 'settings':    require_login(); post_or_view('do_settings', 'view_settings'); break;
    case 'admin':       require_admin(); view_admin(); break;
    case 'admin_users': require_admin(); view_admin_users(); break;
    case 'admin_repos': require_admin(); view_admin_repos(); break;
    case 'admin_save':  require_admin(); if (is_post()) do_admin_save(); else redirect(url('admin')); break;
    default:            view_home(); break;
}