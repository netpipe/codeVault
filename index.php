<?php
/* ============================================================================
   CodeVault — single-file encrypted source hosting server (PHP + SQLite)
   ----------------------------------------------------------------------------
   Features : users, repos, browse/history/search, admin panel, diff-based
              push/pull sync API, AES-256-GCM encryption at rest,
              web upload (files / folder / zip), apply .diff/.patch files,
              edit in browser, revert a commit, restore a file version,
              roll the repo back to any commit, ZIP download (also of any commit),
              browse files at any commit, download with history (.sqlite), duplicate detection,
              files up to 50 MB (big files travel outside the JSON),
              small changes stored as diffs (full copy every 20th version),
              shared access (collaborators with read or read + write),
              Compact: old history stored as diffs too (admin, or php index.php compact)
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
define('MAX_PUSH_BYTES', 25 * 1024 * 1024);   // max JSON push payload (big files travel separately, see ?a=blob)
define('MAX_FILE_BYTES', 50 * 1024 * 1024);   // max single file (the client reads this from the server)
define('INLINE_MAX_BYTES', 2 * 1024 * 1024);  // bigger files are sent / fetched on their own, not inside the JSON
define('DIFF_MAX_BYTES', 4 * 1024 * 1024);    // no line diff is stored / shown for files bigger than this
define('MAX_UPLOAD_BYTES', 200 * 1024 * 1024); // web upload total (php.ini post_max_size must allow it too)
define('BIG_MEMORY', '1024M');                // memory_limit raised to this for big-file requests (if PHP allows)
define('DELTA_MAX_BYTES', 1024 * 1024);       // a change whose diff is smaller than this is stored as just the diff
define('KEYFRAME_EVERY', 20);                 // ... but every 20th version of a file is a full copy again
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
.btn.secondary,.btn.small.secondary{background:var(--panel2);border-color:var(--border);color:var(--text)}.btn.secondary:hover{background:#30363d}
.repoactions form.inline{margin:0}
.repoactions .btn{margin:2px 0}
textarea.codearea{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12.5px;line-height:1.45;width:100%;max-width:100%;tab-size:4;white-space:pre;overflow:auto}
.flash.warn{border-color:#d29922;background:rgba(210,153,34,.12)}
.pill{display:inline-block;border-radius:20px;font-size:11.5px;padding:0 8px;border:1px solid}
.pill.ok{color:var(--green);border-color:var(--green)}.pill.err{color:var(--red);border-color:var(--red)}
.verbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;border:1px solid #d29922;background:rgba(210,153,34,.12);border-radius:6px;padding:8px 12px;margin:10px 0}
td.acts{white-space:nowrap;text-align:right}
td.acts form.inline,td.acts a{margin-left:6px}
input[type=file]{color:var(--muted);max-width:100%}
table.hunk td.ladd,table.hunk td.ldel,table.hunk td.lctx{width:1%;padding:0 4px;text-align:center}
@media (max-width:640px){.navsearch{display:none}.navrow{height:auto;min-height:54px;flex-wrap:wrap;padding:8px 0;gap:8px}
 .navlinks{white-space:normal;flex-wrap:wrap;gap:10px;margin-left:0}
 table.list td,table.list th{padding:7px 8px}.panel.pad0{overflow-x:auto}
 td.acts{white-space:normal;text-align:left}td.acts form.inline,td.acts a{display:inline-block;margin:2px 4px 2px 0}}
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
        $cols = array_column($pdo->query('PRAGMA table_info(file_versions)')->fetchAll(PDO::FETCH_ASSOC), 'name');
        foreach (['moved_from', 'moved_to'] as $mc)                                   // renames: where a file came from / went
            if (!in_array($mc, $cols, true)) $pdo->exec("ALTER TABLE file_versions ADD COLUMN $mc TEXT");
        if (!in_array('base_id', $cols, true)) {
            $pdo->exec('ALTER TABLE file_versions ADD COLUMN base_id INTEGER');          // NULL = full copy
            $pdo->exec('ALTER TABLE file_versions ADD COLUMN chain INTEGER NOT NULL DEFAULT 0'); // diffs since the last full copy
        }
        // collaborators: other users who may read (or also write to) a repository, private ones included
        $pdo->exec("CREATE TABLE IF NOT EXISTS repo_members (
          repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
          user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          access TEXT NOT NULL DEFAULT 'read',
          added_at INTEGER NOT NULL,
          PRIMARY KEY (repo_id, user_id))");
        $pdo->exec('CREATE INDEX IF NOT EXISTS idx_members_user ON repo_members(user_id)');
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
    $na = count($a); $nb = count($b);
    // common start / end are kept as context without running the (quadratic) LCS over them
    $pre = 0;
    while ($pre < $na && $pre < $nb && $a[$pre] === $b[$pre]) $pre++;
    $suf = 0;
    while ($suf < $na - $pre && $suf < $nb - $pre && $a[$na - 1 - $suf] === $b[$nb - 1 - $suf]) $suf++;
    $ops = [];
    for ($i = 0; $i < $pre; $i++) $ops[] = [' ', $a[$i]];
    $am = array_slice($a, $pre, $na - $pre - $suf); $bm = array_slice($b, $pre, $nb - $pre - $suf);
    $n = count($am); $m = count($bm);
    if ($n * $m > 4000000) { // too big for the LCS table: Myers (fast when the changes are few), else replace all
        $my = ($n + $m) <= 400000 ? diff_myers($am, $bm, 1000) : null;
        if ($my !== null) foreach ($my as $o) $ops[] = $o;
        else {
            foreach ($am as $l) $ops[] = ['-', $l];
            foreach ($bm as $l) $ops[] = ['+', $l];
        }
    } else {
        $dp = [];
        for ($i = 0; $i <= $n; $i++) $dp[$i] = array_fill(0, $m + 1, 0);
        for ($i = $n - 1; $i >= 0; $i--) {
            for ($j = $m - 1; $j >= 0; $j--) {
                $dp[$i][$j] = ($am[$i] === $bm[$j]) ? $dp[$i + 1][$j + 1] + 1 : max($dp[$i + 1][$j], $dp[$i][$j + 1]);
            }
        }
        $i = 0; $j = 0;
        while ($i < $n && $j < $m) {
            if ($am[$i] === $bm[$j]) { $ops[] = [' ', $am[$i]]; $i++; $j++; }
            elseif ($dp[$i + 1][$j] >= $dp[$i][$j + 1]) { $ops[] = ['-', $am[$i]]; $i++; }
            else { $ops[] = ['+', $bm[$j]]; $j++; }
        }
        while ($i < $n) $ops[] = ['-', $am[$i++]];
        while ($j < $m) $ops[] = ['+', $bm[$j++]];
    }
    for ($i = $na - $suf; $i < $na; $i++) $ops[] = [' ', $a[$i]];
    return $ops;
}

// Myers' O(ND) diff: lines of $a vs $b -> ops [' '|'-'|'+', line]; null when more than $maxD lines differ
function diff_myers(array $a, array $b, int $maxD): ?array {
    $n = count($a); $m = count($b);
    $v = [1 => 0]; $trace = [];
    for ($d = 0; $d <= min($n + $m, $maxD); $d++) {
        $trace[] = $v;
        for ($k = -$d; $k <= $d; $k += 2) {
            if ($k === -$d || ($k !== $d && ($v[$k - 1] ?? -1) < ($v[$k + 1] ?? -1))) $x = $v[$k + 1] ?? 0;
            else $x = ($v[$k - 1] ?? 0) + 1;
            $y = $x - $k;
            while ($x < $n && $y < $m && $a[$x] === $b[$y]) { $x++; $y++; }
            $v[$k] = $x;
            if ($x >= $n && $y >= $m) {                       // reached the end: walk the trace back
                $ops = []; $x = $n; $y = $m;
                for ($dd = $d; $dd >= 0; $dd--) {
                    $tv = $trace[$dd]; $kk = $x - $y;
                    $pk = ($kk === -$dd || ($kk !== $dd && ($tv[$kk - 1] ?? -1) < ($tv[$kk + 1] ?? -1))) ? $kk + 1 : $kk - 1;
                    $px = $tv[$pk] ?? 0; $py = $px - $pk;
                    while ($x > $px && $y > $py) { $ops[] = [' ', $a[$x - 1]]; $x--; $y--; }
                    if ($dd > 0) { if ($x === $px) $ops[] = ['+', $b[$y - 1]]; else $ops[] = ['-', $a[$x - 1]]; }
                    $x = $px; $y = $py;
                }
                return array_reverse($ops);
            }
        }
    }
    return null;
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

/* Applies hunks bottom-up. $fuzz > 0 also looks up to that many lines away
   for the hunk's text (like `patch` does when lines moved). $loose ignores a
   trailing \r when comparing and gives added lines the file's line ending. */
function hunks_apply(array $lines, array $hunks, int $fuzz = 0, bool $loose = false, bool $crlf = false): array {
    usort($hunks, function ($a, $b) {
        $pa = $a['old_count'] === 0 ? $a['old_start'] : $a['old_start'] - 1;
        $pb = $b['old_count'] === 0 ? $b['old_start'] : $b['old_start'] - 1;
        return $pb <=> $pa; // bottom-up so indexes stay valid
    });
    $limit = count($lines);
    foreach ($hunks as $h) {
        $start = $h['old_count'] === 0 ? $h['old_start'] : $h['old_start'] - 1;
        $old = [];
        foreach ($h['lines'] as [$t, $c]) if ($t !== '+') $old[] = $c;
        $n = count($old); $found = -1;
        for ($d = 0; $d <= $fuzz && $found < 0; $d++) {
            foreach ($d === 0 ? [$start] : [$start - $d, $start + $d] as $p) {
                if ($p < 0 || $p + $n > $limit) continue;
                $ok = true;
                for ($k = 0; $k < $n; $k++) {
                    $x = $lines[$p + $k]; $y = $old[$k];
                    if ($x !== $y && !($loose && rtrim($x, "\r") === rtrim($y, "\r"))) { $ok = false; break; }
                }
                if ($ok) { $found = $p; break; }
            }
        }
        if ($found < 0) return ['ok' => false, 'error' => 'context mismatch at original line ' . ($start + 1)];
        $seg = []; $k = 0;
        foreach ($h['lines'] as [$t, $c]) {
            if ($t === ' ') { $seg[] = $lines[$found + $k]; $k++; }
            elseif ($t === '-') $k++;
            elseif (!$loose) $seg[] = $c;
            else { $c = rtrim($c, "\r"); $seg[] = $crlf ? $c . "\r" : $c; }
        }
        array_splice($lines, $found, $n, $seg);
        $limit = $found;
    }
    return ['ok' => true, 'lines' => $lines];
}

function apply_unified_diff(string $original, array $hunks, int $fuzz = 0): array {
    $r = hunks_apply(diff_split($original), $hunks, $fuzz);
    return $r['ok'] ? ['ok' => true, 'text' => implode("\n", $r['lines'])] : $r;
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

// what $u may do with $repo: 'admin', 'owner', 'write' / 'read' (collaborator), or null (nothing special)
function repo_access(array $repo, ?array $u): ?string {
    if ($u === null) return null;
    if ($u['role'] === 'admin') return 'admin';
    if ((int)$u['id'] === (int)$repo['owner_id']) return 'owner';
    $a = val('SELECT access FROM repo_members WHERE repo_id = ? AND user_id = ?', [$repo['id'], $u['id']]);
    return $a === null ? null : ($a === 'write' ? 'write' : 'read');
}

// browse, download, clone / pull: public repos, or anyone with access
function can_view(array $repo, ?array $u): bool {
    return !$repo['is_private'] || repo_access($repo, $u) !== null;
}

// push, upload, edit, apply patches, revert, roll back, restore: owner, admin, write collaborators
function can_push(array $repo, ?array $u): bool {
    return in_array(repo_access($repo, $u), ['admin', 'owner', 'write'], true);
}

// public/private, collaborators, delete: the owner (or an admin) only
function can_manage(array $repo, ?array $u): bool {
    return in_array(repo_access($repo, $u), ['admin', 'owner'], true);
}

function repo_stats(int $repoId): array {
    return [
        'files'   => (int)val('SELECT COUNT(*) FROM files WHERE repo_id=?', [$repoId]),
        'bytes'   => (int)val('SELECT COALESCE(SUM(size),0) FROM files WHERE repo_id=?', [$repoId]),
        'commits' => (int)val('SELECT COUNT(*) FROM commits WHERE repo_id=?', [$repoId]),
    ];
}

function file_content_at(int $versionId): ?string {
    static $cache = [], $bytes = 0;                 // versions never change, so rebuilt ones can be reused
    if (array_key_exists($versionId, $cache)) return $cache[$versionId];
    $v = one('SELECT id, action, content, diff, base_id, sha FROM file_versions WHERE id = ?', [$versionId]);
    if ($v === null || $v['action'] === 'delete') return null;
    if ($v['base_id'] === null) {
        if ($v['content'] === null) return null;
        $out = dec_data($v['content']);
    } else {
        $base = file_content_at((int)$v['base_id']);   // at most KEYFRAME_EVERY steps back
        $r = $base === null ? ['ok' => false, 'error' => 'base missing'] : apply_unified_diff($base, parse_unified_diff(dec_data($v['diff'])));
        if (!$r['ok']) { error_log("CodeVault: can't rebuild version $versionId: " . $r['error']); return null; }
        $out = $r['text'];
        if ($v['sha'] !== null && hash('sha256', $out) !== $v['sha']) error_log("CodeVault: version $versionId rebuilt with a different sha256");
    }
    if (strlen($out) <= DIFF_MAX_BYTES) {
        if ($bytes > 64 * 1048576 || count($cache) > 512) { $cache = []; $bytes = 0; }
        $cache[$versionId] = $out; $bytes += strlen($out);
    }
    return $out;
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
    if ($mode === 'push' && !can_push($repo, $u)) throw new ApiError(403, 'read-only access: changing this repository needs write access (owner, admin or a write collaborator)');
    return $repo;
}

function store_version(int $repoId, string $commitHash, string $path, string $action, ?string $content, ?string $diff, ?string $sha, ?int $size,
                       ?int $prevVid = null, ?string $old = null): int {
    $baseId = null; $chain = 0;
    if ($action === 'modify' && $prevVid !== null && $old !== null && $content !== null && $diff !== null
        && strlen($diff) <= DELTA_MAX_BYTES && strlen($diff) < strlen($content) && !is_binary($content)) {
        $prevChain = (int)val('SELECT chain FROM file_versions WHERE id = ?', [$prevVid]);
        if ($prevChain + 1 < KEYFRAME_EVERY) {
            $r = apply_unified_diff($old, parse_unified_diff($diff));      // must rebuild exactly, or keep a full copy
            if ($r['ok'] && $r['text'] === $content) { $baseId = $prevVid; $chain = $prevChain + 1; }
        }
    }
    q('INSERT INTO file_versions (repo_id,commit_hash,path,action,content,diff,sha,size,created_at,base_id,chain) VALUES (?,?,?,?,?,?,?,?,?,?,?)',
      [$repoId, $commitHash, $path, $action,
       ($content === null || $baseId !== null) ? null : enc_data($content),
       $diff === null ? null : enc_data($diff),
       $sha, $size, time(), $baseId, $chain]);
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
        $content = !empty($f['blob']) ? take_blob($GLOBALS['push_user'], $f) : b64d($f['content_b64'] ?? '');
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
        if ($new === null && !empty($f['blob'])) $new = take_blob($GLOBALS['push_user'], $f);
        if ($new === null && !empty($f['content_b64'])) $new = b64d($f['content_b64']);
        if ($new === null) throw new ApiError(400, "patch failed for $path ($patchErr) and no content_b64 fallback");
        if (strlen($new) > MAX_FILE_BYTES) throw new ApiError(413, "too large: $path");
        $sha = hash('sha256', $new);
        if (!empty($f['new_sha']) && $f['new_sha'] !== $sha) throw new ApiError(400, "result hash mismatch: $path");
        $diffStore = !empty($f['diff']) ? $f['diff']
                   : ((strlen((string)$old) > DIFF_MAX_BYTES || strlen($new) > DIFF_MAX_BYTES || is_binary((string)$old) || is_binary($new)) ? null
                      : make_unified_diff((string)$old, $new, $path));
        $vid = store_version($repo['id'], $commitHash, $path, 'modify', $new, $diffStore, $sha, strlen($new), (int)$row['version_id'], (string)$old);
        upsert_file($repo['id'], $path, $vid, $sha, strlen($new));
        return $path;
    }

    if ($action === 'delete') {
        if (!$row) throw new ApiError(404, "not on server: $path");
        store_version($repo['id'], $commitHash, $path, 'delete', null, null, null, null);
        q('DELETE FROM files WHERE id = ?', [$row['id']]);
        return $path;
    }

    if ($action === 'move') {                       // a rename, kept as one (the history follows the file)
        $from = normalize_path($f['from'] ?? '');
        if ($from === '' || $from === $path) throw new ApiError(400, "move: invalid 'from' for $path");
        move_one($repo, $commitHash, $from, $path, (string)($f['old_sha'] ?? ''));
        return $path;
    }

    throw new ApiError(400, "unknown action: $action (use create|modify|delete|move)");
}

/* ============================ RENAME / MOVE ===============================
   A move is stored as what it is: the old path gets a 'delete' row that says where the file went
   (moved_to), the new path a 'create' row that says where it came from (moved_from) and reuses the old
   content (a reference to the old version - nothing is stored twice). Everything that reads trees, ZIPs
   and pulls keeps working; the file history and the sync client follow the move. */
function move_one(array $repo, string $commitHash, string $from, string $to, string $oldSha = ''): void {
    $row = one('SELECT * FROM files WHERE repo_id = ? AND path = ?', [$repo['id'], $from]);
    if (!$row) throw new ApiError(404, "not on server: $from");
    if ($oldSha !== '' && $oldSha !== $row['sha']) throw new ApiError(409, "server changed, re-pull: $from");
    if (one('SELECT 1 FROM files WHERE repo_id = ? AND path = ?', [$repo['id'], $to])) throw new ApiError(409, "already exists: $to");
    $vid = (int)$row['version_id']; $now = time();
    $old = file_content_at($vid);
    if ($old === null) throw new ApiError(500, "can't read $from");
    q('INSERT INTO file_versions (repo_id,commit_hash,path,action,content,diff,sha,size,created_at,base_id,chain,moved_to) VALUES (?,?,?,?,NULL,NULL,NULL,NULL,?,NULL,0,?)',
      [$repo['id'], $commitHash, $from, 'delete', $now, $to]);
    $chain = (int)val('SELECT chain FROM file_versions WHERE id = ?', [$vid]);
    $same = apply_unified_diff($old, []);                       // a reference must give back exactly the same bytes
    $ref = $chain + 1 < KEYFRAME_EVERY && $same['ok'] && $same['text'] === $old;
    q('INSERT INTO file_versions (repo_id,commit_hash,path,action,content,diff,sha,size,created_at,base_id,chain,moved_from) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
      [$repo['id'], $commitHash, $to, 'create', $ref ? null : enc_data($old), $ref ? enc_data('') : null, $row['sha'], (int)$row['size'], $now,
       $ref ? $vid : null, $ref ? $chain + 1 : 0, $from]);
    $nv = (int)db()->lastInsertId();
    q('DELETE FROM files WHERE id = ?', [$row['id']]);
    upsert_file((int)$repo['id'], $to, $nv, (string)$row['sha'], (int)$row['size']);
}
// [['from' => .., 'to' => ..], ...] files or whole folders -> [[fromFile, toFile], ...]
function plan_moves(array $repo, array $moves): array {
    $cur = current_tree((int)$repo['id']); $out = []; $src = []; $dst = [];
    foreach ($moves as $m) {
        if (!is_array($m)) throw new ApiError(400, 'bad move entry');
        $from = normalize_path((string)($m['from'] ?? '')); $to = normalize_path((string)($m['to'] ?? ''));
        if ($from === '' || $to === '') throw new ApiError(400, 'invalid path');
        if ($from === $to) throw new ApiError(400, "same path: $from");
        if (isset($cur[$from])) $pairs = [[$from, $to]];
        else {
            if (strpos($to . '/', $from . '/') === 0) throw new ApiError(400, "can't move a folder into itself: $from -> $to");
            $pairs = [];
            foreach ($cur as $p => $_) if (strpos($p, $from . '/') === 0) $pairs[] = [$p, $to . substr($p, strlen($from))];
            if (!$pairs) throw new ApiError(404, "not on server: $from");
        }
        foreach ($pairs as [$a, $b]) {
            if (isset($src[$a])) throw new ApiError(400, "moved twice: $a");
            if (isset($dst[$b])) throw new ApiError(409, "two files would end up at $b");
            if (isset($cur[$b])) throw new ApiError(409, "already exists: $b");
            $src[$a] = true; $dst[$b] = true; $out[] = [$a, $b];
        }
    }
    return $out;
}
function moves_message(array $moves, array $pairs): string {
    if (count($moves) === 1) return 'Move ' . normalize_path((string)$moves[0]['from']) . ' -> ' . normalize_path((string)$moves[0]['to']);
    return 'Move ' . count($pairs) . ' files';
}
function commit_moves(array $repo, array $u, string $message, array $pairs, ?string $base = null): string {
    $own = !db()->inTransaction(); if ($own) db()->beginTransaction();
    try {
        $head = val('SELECT head_commit FROM repos WHERE id = ?', [$repo['id']]);
        if ($base !== null && ($base === '' ? $head !== null : $base !== $head)) throw new ApiError(409, 'base mismatch: server head is ' . ($head ?? 'null') . ' — pull and retry');
        $hash = bin2hex(random_bytes(20));
        q('INSERT INTO commits (repo_id,hash,parent,user_id,message,created_at) VALUES (?,?,?,?,?,?)', [$repo['id'], $hash, $head, $u['id'], $message, time()]);
        foreach ($pairs as [$a, $b]) move_one($repo, $hash, $a, $b);
        q('UPDATE repos SET head_commit = ?, updated_at = ? WHERE id = ?', [$hash, time(), $repo['id']]);
        if ($own) db()->commit();
        return $hash;
    } catch (Throwable $e) { if ($own && db()->inTransaction()) db()->rollBack(); throw $e; }
}
function api_move(?array $u): void {     // POST JSON {repo, moves:[{from,to}], message?, base_commit?} - files or whole folders, one commit
    if (!$u) api_err(401, 'auth required');
    $p = json_decode((string)file_get_contents('php://input', false, null, 0, 1048576), true);
    if (!is_array($p)) api_err(400, 'invalid JSON');
    try {
        $repo = require_repo((string)($p['repo'] ?? ''), $u, 'push');
        $moves = $p['moves'] ?? [];
        if (!is_array($moves) || !$moves || count($moves) > 1000) throw new ApiError(400, 'moves: 1 to 1000 entries of {from, to}');
        $pairs = plan_moves($repo, $moves);
        $msg = str_cut(trim((string)($p['message'] ?? '')), 1000);
        $hash = commit_moves($repo, $u, $msg !== '' ? $msg : moves_message($moves, $pairs), $pairs, isset($p['base_commit']) ? (string)$p['base_commit'] : null);
        api_out(['ok' => true, 'commit' => $hash, 'moved' => array_map(function ($x) { return ['from' => $x[0], 'to' => $x[1]]; }, $pairs)]);
    } catch (ApiError $e) { api_err($e->code, $e->getMessage()); }
}

function api_push(?array $u): void {
    if (!$u) api_err(401, 'auth required');
    ensure_memory();
    $GLOBALS['push_user'] = $u;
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
        if ($base !== null && ($base === '' ? $head !== null : $base !== $head)) {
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
            foreach ($files as $f) if (!empty($f['blob']) && preg_match('/^[0-9a-f]{64}$/', (string)($f['new_sha'] ?? ''))) @unlink(blob_path($u, strtolower($f['new_sha'])));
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
    ensure_memory();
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
            foreach (all('SELECT f.path, f.sha, f.size, f.version_id FROM files f WHERE f.repo_id=? ORDER BY f.path', [$repo['id']]) as $fr) {
                $changes[] = (int)$fr['size'] > INLINE_MAX_BYTES
                    ? ['action' => 'create', 'path' => $fr['path'], 'fetch' => true, 'size' => (int)$fr['size'], 'new_sha' => $fr['sha']]
                    : ['action' => 'create', 'path' => $fr['path'], 'content_b64' => base64_encode((string)file_content_at((int)$fr['version_id'])), 'new_sha' => $fr['sha']];
            }
        } else {
            $hashes = array_column($chain, 'hash');
            $ph = implode(',', array_fill(0, count($hashes), '?'));
            $paths = all("SELECT DISTINCT path FROM file_versions WHERE repo_id = ? AND commit_hash IN ($ph)", array_merge([$repo['id']], $hashes));
            $atBase = function (string $p) use ($repo, $baseCommit) {
                return one('SELECT fv.* FROM file_versions fv JOIN commits c ON c.hash=fv.commit_hash
                            WHERE fv.repo_id=? AND fv.path=? AND c.id <= ? ORDER BY c.id DESC, fv.id DESC LIMIT 1', [$repo['id'], $p, $baseCommit['id']]);
            };
            $origin = [];                         // moved path -> the path it had at the client's base (A -> B -> C gives C <- A)
            // only clients that understand 'move' get moves (&moves=1); older clients keep getting delete + create
            if (!empty($_GET['moves'])) foreach (all("SELECT fv.path, fv.moved_from FROM file_versions fv JOIN commits c ON c.hash = fv.commit_hash
                          WHERE fv.repo_id = ? AND fv.moved_from IS NOT NULL AND fv.commit_hash IN ($ph) ORDER BY c.id, fv.id", array_merge([$repo['id']], $hashes)) as $m) {
                $src = $origin[$m['moved_from']] ?? $m['moved_from']; unset($origin[$m['moved_from']]); $origin[$m['path']] = $src;
            }
            $skipPath = []; $movedBase = [];
            foreach ($origin as $to => $from) {
                $curTo = one('SELECT sha FROM files WHERE repo_id=? AND path=?', [$repo['id'], $to]);
                $fromV = $atBase($from); $toV = $atBase($to);
                if ($curTo === null || $fromV === null || $fromV['action'] === 'delete' || ($toV !== null && $toV['action'] !== 'delete')) continue;
                if (one('SELECT 1 FROM files WHERE repo_id=? AND path=?', [$repo['id'], $from])) continue;     // the old path is in use again: not a plain move
                $changes[] = ['action' => 'move', 'from' => $from, 'path' => $to, 'old_sha' => $fromV['sha'], 'new_sha' => $curTo['sha']];
                $skipPath[$from] = true;
                if ($fromV['sha'] === $curTo['sha']) $skipPath[$to] = true; else $movedBase[$to] = $fromV;   // changed too: a diff against the moved file follows
            }
            foreach ($paths as $pr) {
                $path = $pr['path'];
                if (isset($skipPath[$path])) continue;
                $cur = one('SELECT f.* FROM files f WHERE f.repo_id=? AND f.path=?', [$repo['id'], $path]);
                if ($cur !== null && (int)$cur['size'] > INLINE_MAX_BYTES) {     // big: the client downloads it on its own
                    $changes[] = ['action' => 'modify', 'path' => $path, 'fetch' => true, 'size' => (int)$cur['size'], 'new_sha' => $cur['sha']];
                    continue;
                }
                if ($cur !== null) $cur['cur_text'] = (string)file_content_at((int)$cur['version_id']);
                $oldV = one('SELECT fv.* FROM file_versions fv JOIN commits c ON c.hash=fv.commit_hash
                             WHERE fv.repo_id=? AND fv.path=? AND c.id <= ? ORDER BY c.id DESC, fv.id DESC LIMIT 1',
                            [$repo['id'], $path, $baseCommit['id']]);
                if (isset($movedBase[$path])) $oldV = $movedBase[$path];
                if ($cur === null) {
                    if ($oldV !== null) $changes[] = ['action' => 'delete', 'path' => $path];
                } elseif ($oldV === null || $oldV['action'] === 'delete') {
                    $changes[] = ['action' => 'create', 'path' => $path, 'content_b64' => base64_encode($cur['cur_text']), 'new_sha' => $cur['sha']];
                } else {
                    $oldC = (string)file_content_at((int)$oldV['id']);
                    $newC = $cur['cur_text'];
                    if ($oldC === $newC) continue;
                    if (is_binary($oldC) || is_binary($newC) || strlen($oldC) > DIFF_MAX_BYTES || strlen($newC) > DIFF_MAX_BYTES) {
                        $changes[] = ['action' => 'create', 'path' => $path, 'content_b64' => base64_encode($newC), 'new_sha' => $cur['sha']];
                    } else {
                        $changes[] = ['action' => 'modify', 'path' => $path, 'diff' => make_unified_diff($oldC, $newC, $path), 'new_sha' => $cur['sha']];
                    }
                }
            }
        }
        api_out([
            'ok' => true, 'repo' => $repoFull, 'base' => $base, 'head' => $head, 'snapshot' => $snapshot, 'limits' => limits(),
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
        api_out(['ok' => true, 'repo' => $repo['owner'] . '/' . $repo['name'], 'head' => $repo['head_commit'], 'files' => $files, 'limits' => limits()]);
    } catch (ApiError $e) { api_err($e->code, $e->getMessage()); }
}

function api_serve_file(?array $u): void {
    if (!$u) api_err(401, 'auth required');
    ensure_memory();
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
            $f = ['path' => $v['path'], 'action' => $v['action'], 'version_id' => (int)$v['id'],
                  'moved_from' => $v['moved_from'] ?? null, 'moved_to' => $v['moved_to'] ?? null,
                  'diff' => $v['diff'] !== null ? dec_data($v['diff']) : null, 'binary' => false];
            if ($v['action'] !== 'delete' && $f['diff'] === null && (int)$v['size'] <= 262144) {
                $txt = (string)file_content_at((int)$v['id']);
                if (is_binary($txt)) $f['binary'] = true; else $f['text'] = $txt;
            } elseif ($v['action'] !== 'delete' && $f['diff'] === null) {
                $f['large'] = true; $f['size'] = (int)$v['size'];
            }
            $files[] = $f;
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
    if (!preg_match('/^[A-Za-z0-9._-]{1,64}$/', $name) || $name === '.' || $name === '..') api_err(400, 'invalid name');
    try {
        q('INSERT INTO repos (owner_id,name,description,is_private,created_at,updated_at) VALUES (?,?,?,?,?,?)',
          [$u['id'], $name, str_cut(trim((string)($p['description'] ?? '')), 300), !empty($p['private']) ? 1 : 0, time(), time()]);
    } catch (Exception $ex) { api_err(409, 'repository already exists'); }
    api_out(['ok' => true, 'repo' => $u['username'] . '/' . $name]);
}

function api_list_repos(?array $u): void {
    if (!$u) api_err(401, 'auth required');
    $out = []; $seen = [];
    $add = function (array $r, string $access, string $kind) use (&$out, &$seen) {
        if (isset($seen[$r['id']])) return;
        $seen[$r['id']] = true;
        $out[] = ['repo' => $r['owner'] . '/' . $r['name'], 'head' => $r['head_commit'], 'private' => (bool)$r['is_private'],
                  'description' => $r['description'], 'updated_at' => (int)$r['updated_at'],
                  'access' => $access,                 // owner / admin / write / read
                  'kind' => $kind,                     // mine / shared / public
                  'can_push' => $access !== 'read'];
    };
    foreach (all('SELECT r.*, u.username AS owner FROM repos r JOIN users u ON u.id=r.owner_id WHERE r.owner_id=? ORDER BY r.updated_at DESC', [$u['id']]) as $r)
        $add($r, 'owner', 'mine');
    foreach (all('SELECT r.*, u.username AS owner, m.access FROM repo_members m JOIN repos r ON r.id=m.repo_id JOIN users u ON u.id=r.owner_id
                  WHERE m.user_id=? ORDER BY r.updated_at DESC', [$u['id']]) as $r)
        $add($r, $u['role'] === 'admin' ? 'admin' : ($r['access'] === 'write' ? 'write' : 'read'), 'shared');
    if ($u['role'] === 'admin')
        foreach (all('SELECT r.*, u.username AS owner FROM repos r JOIN users u ON u.id=r.owner_id ORDER BY r.updated_at DESC') as $r) $add($r, 'admin', 'mine');
    foreach (all('SELECT r.*, u.username AS owner FROM repos r JOIN users u ON u.id=r.owner_id WHERE r.is_private = 0 ORDER BY r.updated_at DESC LIMIT 300') as $r)
        $add($r, 'read', 'public');
    api_out(['ok' => true, 'repos' => $out]);
}

function run_api(): void {
    security_headers();
    $a = $_GET['a'] ?? 'hello';
    if ($a === 'hello') {
        $u = api_user();
        api_out(['ok' => true, 'server' => SITE_NAME, 'time' => time(), 'auth' => $u ? ['username' => $u['username']] : null, 'limits' => limits()]);
    }
    if ($a === 'push') { api_push(api_user()); return; }
    switch ($a) {
        case 'repos':       api_list_repos(api_user()); break;
        case 'create_repo': api_create_repo(api_user()); break;
        case 'manifest':    api_manifest(api_user()); break;
        case 'pull':        api_pull(api_user()); break;
        case 'file':        api_serve_file(api_user()); break;
        case 'commit':      api_commit(api_user()); break;
        case 'log':         api_log(api_user()); break;
        case 'revert':      api_revert(api_user()); break;
        case 'rollback':    api_rollback(api_user()); break;
        case 'restore':     api_restore(api_user()); break;
        case 'apply_patch': api_apply_patch(api_user()); break;
        case 'archive':     api_archive(api_user()); break;
        case 'blob':        api_blob(api_user()); break;
        case 'move':        api_move(api_user()); break;
        default:            api_err(400, 'unknown action');
    }
}

/* ===================== EDITING, PATCHES & REVERT ===========================
   One commit engine for the web pages and the API: commit_changes() takes
   [path => new content | null (= delete)] and writes a normal commit (same
   tables and format as a client push). So everything done on the web shows up
   in History, comes down with a client Pull, and can itself be reverted.
=========================================================================== */

function current_tree(int $repoId): array {          // path => row (sha, size, version_id)
    $t = [];
    foreach (all('SELECT path, sha, size, version_id FROM files WHERE repo_id = ?', [$repoId]) as $r) $t[$r['path']] = $r;
    return $t;
}

function tree_at(int $repoId, int $commitId): array { // files right after commit $commitId: path => version id
    $t = [];
    foreach (all('SELECT fv.id, fv.path, fv.action FROM file_versions fv JOIN commits c ON c.hash = fv.commit_hash
                  WHERE fv.repo_id = ? AND c.repo_id = ? AND c.id <= ? ORDER BY c.id, fv.id', [$repoId, $repoId, $commitId]) as $v) {
        if ($v['action'] === 'delete') unset($t[$v['path']]); else $t[$v['path']] = (int)$v['id'];
    }
    return $t;
}

function commit_changes(array $repo, array $u, string $message, array $changes): array {
    $message = str_cut(trim($message), 1000);
    if ($message === '') $message = 'update';
    $own = !db()->inTransaction();
    if ($own) db()->beginTransaction();
    try {
        $head = val('SELECT head_commit FROM repos WHERE id = ?', [$repo['id']]);
        $cur = current_tree((int)$repo['id']);
        $hash = bin2hex(random_bytes(20)); $now = time(); $applied = []; $started = false;
        ksort($changes, SORT_STRING);
        foreach ($changes as $path => $content) {
            $path = normalize_path((string)$path);
            if ($path === '') throw new ApiError(400, 'invalid path');
            $row = $cur[$path] ?? null;
            if ($content === null) {
                if (!$row) continue;
                $act = 'delete';
            } else {
                $content = (string)$content;
                if (strlen($content) > MAX_FILE_BYTES) throw new ApiError(413, "too large: $path (max " . fmt_bytes(MAX_FILE_BYTES) . ')');
                $sha = hash('sha256', $content);
                if ($row && $row['sha'] === $sha) continue;          // unchanged
                $act = $row ? 'modify' : 'create';
            }
            if (!$started) {
                q('INSERT INTO commits (repo_id,hash,parent,user_id,message,created_at) VALUES (?,?,?,?,?,?)',
                  [$repo['id'], $hash, $head, $u['id'], $message, $now]);
                $started = true;
            }
            if ($act === 'delete') {
                store_version((int)$repo['id'], $hash, $path, 'delete', null, null, null, null);
                q('DELETE FROM files WHERE repo_id = ? AND path = ?', [$repo['id'], $path]);
            } elseif ($act === 'create') {
                $vid = store_version((int)$repo['id'], $hash, $path, 'create', $content, null, $sha, strlen($content));
                upsert_file((int)$repo['id'], $path, $vid, $sha, strlen($content));
            } else {
                $old = (string)file_content_at((int)$row['version_id']);
                $diff = (is_binary($old) || is_binary($content) || strlen($old) > DIFF_MAX_BYTES || strlen($content) > DIFF_MAX_BYTES) ? null : make_unified_diff($old, $content, $path);
                $vid = store_version((int)$repo['id'], $hash, $path, 'modify', $content, $diff, $sha, strlen($content), (int)$row['version_id'], $old);
                upsert_file((int)$repo['id'], $path, $vid, $sha, strlen($content));
            }
            $applied[] = ['path' => $path, 'action' => $act];
        }
        if ($started) q('UPDATE repos SET head_commit = ?, updated_at = ? WHERE id = ?', [$hash, $now, $repo['id']]);
        if ($own) db()->commit();
        return ['commit' => $started ? $hash : null, 'applied' => $applied];
    } catch (Throwable $e) {
        if ($own && db()->inTransaction()) db()->rollBack();
        throw $e;
    }
}

function tree_rows(int $repoId, int $commitId): array {  // like the files table, for the state after a commit
    $rows = [];
    foreach (tree_at($repoId, $commitId) as $p => $vid) {
        $v = one('SELECT size, sha FROM file_versions WHERE id = ?', [$vid]);
        $rows[] = ['path' => $p, 'size' => (int)$v['size'], 'sha' => $v['sha'], 'version_id' => $vid];
    }
    usort($rows, function ($a, $b) { return strcasecmp($a['path'], $b['path']); });
    return $rows;
}

function build_zip(array $repo, ?array $at): string {        // returns a temp file path
    ensure_memory();
    $tmp = tempnam(sys_get_temp_dir(), 'cvz');
    $z = new ZipArchive();
    $z->open($tmp, ZipArchive::OVERWRITE);
    $rows = $at ? tree_rows((int)$repo['id'], (int)$at['id'])
                : all('SELECT path, version_id FROM files WHERE repo_id = ? ORDER BY path', [$repo['id']]);
    foreach ($rows as $f) $z->addFromString($f['path'], (string)file_content_at((int)$f['version_id']));
    if ($z->numFiles === 0) $z->addFromString('EMPTY.txt', "No files at this point.\n");
    $z->close();
    return $tmp;
}

function send_zip(string $tmp, string $name): void {
    header('Content-Type: application/zip');
    header('Content-Disposition: attachment; filename="' . preg_replace('/[^A-Za-z0-9._-]/', '_', $name) . '.zip"');
    header('Content-Length: ' . filesize($tmp));
    readfile($tmp);
    @unlink($tmp);
    exit;
}

function api_archive(?array $u): void {                // ?a=archive&repo=&at=HASH (optional) -> zip
    if (!$u) api_err(401, 'auth required');
    if (!class_exists('ZipArchive')) api_err(501, 'needs the PHP zip extension');
    try {
        $repo = require_repo((string)($_GET['repo'] ?? ''), $u, 'view');
        $at = ($_GET['at'] ?? '') !== '' ? find_commit($repo, (string)$_GET['at']) : null;
        send_zip(build_zip($repo, $at), $repo['name'] . ($at ? '-' . substr($at['hash'], 0, 8) : ''));
    } catch (ApiError $e) { api_err($e->code, $e->getMessage()); }
}

/* ---- big files: sent and fetched on their own, not inside the JSON ----
   Client: POST ?a=blob&repo=R&sha=S with the raw bytes (one file), then a push
   entry {"action":"create"|"modify","path":..,"new_sha":S,"blob":true}.
   Pull: files over INLINE_MAX_BYTES come as {"fetch":true,"size":..} and the
   client downloads them with ?a=file. */

function ensure_memory(string $want = BIG_MEMORY): void {
    $cur = ini_get('memory_limit');
    if ($cur === false || $cur === '-1') return;
    $bytes = function ($v) { $v = trim((string)$v); $n = (int)$v; $u = strtolower(substr($v, -1));
                             return $u === 'g' ? $n << 30 : ($u === 'm' ? $n << 20 : ($u === 'k' ? $n << 10 : $n)); };
    if ($bytes($cur) < $bytes($want)) @ini_set('memory_limit', $want);
}

function blob_dir(): string {
    $d = DATA_DIR . '/incoming';
    if (!is_dir($d)) @mkdir($d, 0750, true);
    return $d;
}

function blob_path(array $u, string $sha): string { return blob_dir() . '/' . (int)$u['id'] . '-' . $sha; }

function api_blob(?array $u): void {
    if (!$u) api_err(401, 'auth required');
    try {
        $repo = require_repo((string)($_GET['repo'] ?? ''), $u, 'push');
        unset($repo);
        $sha = strtolower((string)($_GET['sha'] ?? ''));
        if (!preg_match('/^[0-9a-f]{64}$/', $sha)) throw new ApiError(400, 'sha must be the sha256 hex of the file');
        $len = (int)($_SERVER['CONTENT_LENGTH'] ?? -1);
        if ($len > MAX_FILE_BYTES) throw new ApiError(413, 'file too large (max ' . fmt_bytes(MAX_FILE_BYTES) . ')');
        foreach (glob(blob_dir() . '/*') ?: [] as $old) if (filemtime($old) < time() - 86400) @unlink($old);   // stale uploads
        $dest = blob_path($u, $sha);
        $tmp = $dest . '.part' . bin2hex(random_bytes(4));
        $in = fopen('php://input', 'rb'); $out = fopen($tmp, 'wb');
        $h = hash_init('sha256'); $n = 0;
        while (!feof($in)) {
            $chunk = fread($in, 1 << 20);
            if ($chunk === false) break;
            $n += strlen($chunk);
            if ($n > MAX_FILE_BYTES) { fclose($in); fclose($out); @unlink($tmp); throw new ApiError(413, 'file too large (max ' . fmt_bytes(MAX_FILE_BYTES) . ')'); }
            hash_update($h, $chunk); fwrite($out, $chunk);
        }
        fclose($in); fclose($out);
        if (hash_final($h) !== $sha) { @unlink($tmp); throw new ApiError(400, 'upload damaged: sha256 does not match'); }
        rename($tmp, $dest);
        api_out(['ok' => true, 'sha' => $sha, 'size' => $n]);
    } catch (ApiError $e) { api_err($e->code, $e->getMessage()); }
}

function take_blob(array $u, array $f): string {      // content of a push entry sent with ?a=blob
    $sha = strtolower((string)($f['new_sha'] ?? ''));
    $p = preg_match('/^[0-9a-f]{64}$/', $sha) ? blob_path($u, $sha) : '';
    if ($p === '' || !is_file($p)) throw new ApiError(400, 'blob not uploaded: ' . ($f['path'] ?? '?') . ' (send it with ?a=blob first)');
    $c = (string)file_get_contents($p);
    if (hash('sha256', $c) !== $sha) throw new ApiError(400, 'blob damaged: ' . ($f['path'] ?? '?'));
    return $c;
}

function limits(): array {
    return ['max_file_bytes' => MAX_FILE_BYTES, 'max_push_bytes' => MAX_PUSH_BYTES, 'inline_max_bytes' => INLINE_MAX_BYTES];
}

function find_commit(array $repo, string $hash): array {
    $c = one('SELECT * FROM commits WHERE repo_id = ? AND hash = ?', [$repo['id'], $hash]);
    if (!$c) throw new ApiError(404, 'commit not found');
    return $c;
}

/* Revert = undo just what that commit changed, on top of the current files.
   A file changed again later gets the reverse of that commit's diff applied
   to its current text; if that doesn't fit, it is reported as a conflict and
   nothing is committed. */
function revert_plan(array $repo, string $hash): array {
    $rid = (int)$repo['id'];
    $c = find_commit($repo, $hash);
    $before = tree_at($rid, (int)$c['id'] - 1);
    $cur = current_tree($rid);
    $changes = []; $conflicts = [];
    foreach (all('SELECT * FROM file_versions WHERE repo_id = ? AND commit_hash = ? ORDER BY id', [$rid, $c['hash']]) as $v) {
        $p = $v['path'];
        $after = $v['action'] === 'delete' ? null : file_content_at((int)$v['id']);
        $prior = isset($before[$p]) ? file_content_at($before[$p]) : null;
        $now   = isset($cur[$p]) ? file_content_at((int)$cur[$p]['version_id']) : null;
        if ($now === $after) { $changes[$p] = $prior; continue; }        // untouched since: put it back
        if ($now === $prior) continue;                                    // already undone
        if ($after !== null && $prior !== null && $now !== null && !is_binary($now) && !is_binary($after) && !is_binary($prior)
            && max(strlen($now), strlen($after), strlen($prior)) <= DIFF_MAX_BYTES) {
            $res = apply_unified_diff($now, parse_unified_diff(make_unified_diff($after, $prior, $p)), 50);
            if ($res['ok']) { $changes[$p] = $res['text']; continue; }
        }
        $conflicts[] = $p;
    }
    return ['commit' => $c, 'changes' => $changes, 'conflicts' => $conflicts];
}

function rollback_plan(array $repo, string $hash): array {      // whole repo back to the state after $hash
    $rid = (int)$repo['id'];
    $c = find_commit($repo, $hash);
    $target = tree_at($rid, (int)$c['id']);
    $changes = [];
    foreach (current_tree($rid) as $p => $row) if (!isset($target[$p])) $changes[$p] = null;
    foreach ($target as $p => $vid) {
        $cur = one('SELECT sha FROM files WHERE repo_id = ? AND path = ?', [$rid, $p]);
        if ($cur && $cur['sha'] === val('SELECT sha FROM file_versions WHERE id = ?', [$vid])) continue;
        $changes[$p] = (string)file_content_at($vid);
    }
    return ['commit' => $c, 'changes' => $changes];
}

function version_row(array $repo, int $vid): array {
    $v = one('SELECT fv.*, c.id AS cid, c.message FROM file_versions fv JOIN commits c ON c.hash = fv.commit_hash
              WHERE fv.id = ? AND fv.repo_id = ?', [$vid, $repo['id']]);
    if (!$v) throw new ApiError(404, 'version not found');
    return $v;
}

/* ---- standard patch files (diff -u, git diff, svn diff ...) ---- */

function patch_path(string $p): ?string {
    $p = rtrim($p, "\r");
    if (($t = strpos($p, "\t")) !== false) $p = substr($p, 0, $t);   // "--- file<TAB>2024-01-01 ..."
    $p = trim($p);
    if (strlen($p) >= 2 && $p[0] === '"' && substr($p, -1) === '"') $p = stripcslashes(substr($p, 1, -1));
    return ($p === '' || $p === '/dev/null') ? null : $p;
}

function patch_parse(string $text): array {
    $L = explode("\n", $text); $n = count($L);
    $files = []; $f = -1; $h = -1;
    $entry = function () { return ['old' => null, 'new' => null, 'hunks' => [], 'binary' => false, 'git' => false, 'minus' => false]; };
    for ($i = 0; $i < $n; $i++) {
        $line = $L[$i];
        if ($f >= 0 && $h >= 0) {
            $hk = &$files[$f]['hunks'][$h];
            if ($hk['oc'] < $hk['old_count'] || $hk['nc'] < $hk['new_count']) {
                $t = $line === '' ? ' ' : $line[0];              // blank line = stripped empty context line
                if ($t === ' ' || $t === '+' || $t === '-') {
                    $hk['lines'][] = [$t, (string)substr($line, 1)];
                    if ($t !== '+') $hk['oc']++;
                    if ($t !== '-') $hk['nc']++;
                    unset($hk); continue;
                }
            }
            if ($line !== '' && $line[0] === '\\') {               // "\ No newline at end of file"
                $last = end($hk['lines']);
                if ($last) { if ($last[0] !== '+') $hk['old_nonl'] = true; if ($last[0] !== '-') $hk['new_nonl'] = true; }
                unset($hk); continue;
            }
            unset($hk);
        }
        $l = rtrim($line, "\r");
        if (strncmp($l, 'diff --git ', 11) === 0) {
            $files[] = $entry(); $f = count($files) - 1; $h = -1; $files[$f]['git'] = true;
            if (preg_match('#^diff --git "?(a/.+?)"? "?(b/.+?)"?$#', $l, $m)) { $files[$f]['old'] = $m[1]; $files[$f]['new'] = $m[2]; }
            continue;
        }
        if ($f >= 0 && $h < 0 && $files[$f]['git']) {
            if (strncmp($l, 'new file mode', 13) === 0)     { $files[$f]['old'] = null; continue; }
            if (strncmp($l, 'deleted file mode', 17) === 0) { $files[$f]['new'] = null; continue; }
            if (strncmp($l, 'rename from ', 12) === 0)      { $files[$f]['old'] = 'a/' . substr($l, 12); continue; }
            if (strncmp($l, 'rename to ', 10) === 0)        { $files[$f]['new'] = 'b/' . substr($l, 10); continue; }
            if (strncmp($l, 'Binary files ', 13) === 0 || $l === 'GIT binary patch') { $files[$f]['binary'] = true; continue; }
        }
        if (strncmp($l, '--- ', 4) === 0 && $i + 1 < $n && strncmp($L[$i + 1], '+++ ', 4) === 0) {
            if ($f < 0 || $h >= 0 || $files[$f]['minus']) { $files[] = $entry(); $f = count($files) - 1; $h = -1; }
            $files[$f]['old'] = patch_path(substr($l, 4));
            $files[$f]['new'] = patch_path(substr($L[$i + 1], 4));
            $files[$f]['minus'] = true; $i++;
            continue;
        }
        if ($f >= 0 && preg_match('/^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/', $l, $m)) {
            $files[$f]['hunks'][] = [
                'old_start' => (int)$m[1], 'old_count' => (isset($m[2]) && $m[2] !== '') ? (int)$m[2] : 1,
                'new_start' => (int)$m[3], 'new_count' => (isset($m[4]) && $m[4] !== '') ? (int)$m[4] : 1,
                'lines' => [], 'oc' => 0, 'nc' => 0, 'old_nonl' => false, 'new_nonl' => false,
            ];
            $h = count($files[$f]['hunks']) - 1;
        }
        // anything else (index lines, mode lines, commit text, "Only in ...") is ignored
    }
    return $files;
}

/* "a/src/x.c" -> the repo path: git diffs drop the a/ b/ prefix; plain diffs
   use the path as-is if it exists, else with its first folder dropped. */
function patch_resolve(?string $p, bool $git, array $exists, string $into): ?string {
    if ($p === null) return null;
    $p = str_replace('\\', '/', $p);
    $cands = [];
    $strip1 = strpos($p, '/') !== false ? substr($p, strpos($p, '/') + 1) : $p;
    if ($git) $cands[] = $strip1;
    else { $cands[] = $p; $cands[] = $strip1; }
    $pre = $into !== '' ? $into . '/' : '';
    foreach ($cands as $c) { $n = normalize_path($pre . $c); if ($n !== '' && isset($exists[$n])) return $n; }
    $pick = ($git || preg_match('#^[ab]/#', $p)) ? $strip1 : $p;
    $n = normalize_path($pre . $pick);
    return $n === '' ? '' : $n;
}

function patch_plan(array $repo, string $text, string $into = ''): array {
    $entries = patch_parse($text);
    $tree = current_tree((int)$repo['id']);
    $work = [];                                                     // path => content|null after earlier entries
    foreach ($tree as $p => $r) $work[$p] = false;                  // false = not loaded yet
    $get = function (string $p) use (&$work, $tree) {
        if (!array_key_exists($p, $work)) return null;
        if ($work[$p] === false) $work[$p] = (string)file_content_at((int)$tree[$p]['version_id']);
        return $work[$p];
    };
    $out = []; $changes = []; $ok = true;
    foreach ($entries as $e) {
        $exists = array_filter($work, function ($v) { return $v !== null; });
        $old = patch_resolve($e['old'], $e['git'], $exists, $into);
        $new = patch_resolve($e['new'], $e['git'], $exists, $into);
        if ($old === null && $new === null) continue;
        $r = ['path' => $new ?? $old, 'from' => null, 'action' => 'modify', 'error' => '', 'before' => null, 'after' => null];
        if ($old === '' || $new === '') { $r['error'] = 'invalid path in patch'; }
        elseif ($e['binary']) { $r['error'] = 'binary patch: upload the file itself instead'; }
        elseif ($old === null) {
            $r['action'] = 'create';
            if ($get($new) !== null) $r['error'] = 'already exists';
            else {
                $lines = []; $nonl = false;
                foreach ($e['hunks'] as $hk) { foreach ($hk['lines'] as [$t, $c]) if ($t === '+') $lines[] = $c; if ($hk['new_nonl']) $nonl = true; }
                $r['after'] = $lines ? implode("\n", $lines) . ($nonl ? '' : "\n") : '';
            }
        } elseif ($new === null) {
            $r['action'] = 'delete';
            if (($r['before'] = $get($old)) === null) $r['error'] = 'not in the repository';
        } else {
            if ($old !== $new) { $r['action'] = 'rename'; $r['from'] = $old; }
            $cur = $get($old);
            if ($cur === null) $r['error'] = 'not in the repository';
            elseif (is_binary($cur)) $r['error'] = 'binary file: upload the file itself instead';
            elseif ($old !== $new && $get($new) !== null) $r['error'] = 'rename target already exists';
            else {
                $r['before'] = $cur;
                $lines = $cur === '' ? [] : explode("\n", $cur);
                $nl = $cur === '' || substr($cur, -1) === "\n";
                if ($cur !== '' && $nl) array_pop($lines);
                $cr = 0; foreach ($lines as $x) if (substr($x, -1) === "\r") $cr++;
                $res = hunks_apply($lines, $e['hunks'], 60, true, $lines && $cr * 2 > count($lines));
                if (!$res['ok']) $r['error'] = $res['error'] . ' (the file is different from what the patch expects)';
                else {
                    $newNl = $nl; $sawNew = false;
                    foreach ($e['hunks'] as $hk) { if ($hk['new_nonl']) { $newNl = false; $sawNew = true; } }
                    if (!$sawNew) foreach ($e['hunks'] as $hk) if ($hk['old_nonl']) $newNl = true;
                    $r['after'] = $res['lines'] ? implode("\n", $res['lines']) . ($newNl ? "\n" : '') : '';
                }
            }
        }
        if ($r['error'] === '') {
            if ($r['action'] === 'delete') { $work[$old] = null; $changes[$old] = null; }
            else {
                if ($r['action'] === 'rename') { $work[$old] = null; $changes[$old] = null; }
                $work[$r['path']] = $r['after']; $changes[$r['path']] = $r['after'];
            }
        } else $ok = false;
        $out[] = $r;
    }
    return ['ok' => $ok && $out, 'files' => $out, 'changes' => $changes,
            'error' => $out ? '' : 'No changes found. Expected a unified diff (lines starting with ---, +++ and @@).'];
}

/* ========================= API: history & revert ========================== */

function api_body(): array {
    $body = file_get_contents('php://input', false, null, 0, MAX_PUSH_BYTES + 1);
    if ($body === false || strlen($body) > MAX_PUSH_BYTES) api_err(413, 'payload too large');
    $p = json_decode((string)$body, true);
    if (!is_array($p)) api_err(400, 'invalid JSON');
    return $p;
}

function api_log(?array $u): void {                 // ?a=log&repo=&limit=  (&path= for one file's versions)
    if (!$u) api_err(401, 'auth required');
    try {
        $repo = require_repo((string)($_GET['repo'] ?? ''), $u, 'view');
        $limit = max(1, min(500, (int)($_GET['limit'] ?? 100)));
        $path = normalize_path($_GET['path'] ?? '');
        if ($path !== '') {
            $curVid = (int)val('SELECT version_id FROM files WHERE repo_id = ? AND path = ?', [$repo['id'], $path]);
            $rows = all('SELECT fv.id, fv.action, fv.sha, fv.size, c.hash, c.message, c.created_at, u.username AS author
                         FROM file_versions fv JOIN commits c ON c.hash = fv.commit_hash LEFT JOIN users u ON u.id = c.user_id
                         WHERE fv.repo_id = ? AND fv.path = ? ORDER BY fv.id DESC LIMIT ' . $limit, [$repo['id'], $path]);
            api_out(['ok' => true, 'path' => $path, 'versions' => array_map(function ($v) use ($curVid) {
                return ['version_id' => (int)$v['id'], 'action' => $v['action'], 'sha' => $v['sha'], 'size' => $v['size'] === null ? null : (int)$v['size'],
                        'commit' => $v['hash'], 'message' => $v['message'], 'author' => $v['author'], 'time' => (int)$v['created_at'],
                        'current' => (int)$v['id'] === $curVid];
            }, $rows)]);
        }
        $rows = all('SELECT c.*, u.username AS author, (SELECT COUNT(*) FROM file_versions fv WHERE fv.repo_id = c.repo_id AND fv.commit_hash = c.hash) AS nfiles
                     FROM commits c LEFT JOIN users u ON u.id = c.user_id WHERE c.repo_id = ? ORDER BY c.id DESC LIMIT ' . $limit, [$repo['id']]);
        api_out(['ok' => true, 'head' => $repo['head_commit'], 'commits' => array_map(function ($c) {
            return ['hash' => $c['hash'], 'parent' => $c['parent'], 'message' => $c['message'], 'author' => $c['author'],
                    'time' => (int)$c['created_at'], 'files' => (int)$c['nfiles']];
        }, $rows)]);
    } catch (ApiError $e) { api_err($e->code, $e->getMessage()); }
}

function api_commit_result(array $res, string $nothing): void {
    api_out(['ok' => true, 'commit' => $res['commit'], 'applied' => $res['applied'], 'message' => $res['commit'] ? '' : $nothing]);
}

function api_revert(?array $u): void {               // POST {repo, commit, message?}
    if (!$u) api_err(401, 'auth required');
    $p = api_body();
    try {
        $repo = require_repo((string)($p['repo'] ?? ''), $u, 'push');
        $plan = revert_plan($repo, (string)($p['commit'] ?? ''));
        if ($plan['conflicts']) {
            http_response_code(409); header('Content-Type: application/json');
            echo json_encode(['ok' => false, 'error' => 'changed again later, revert by hand: ' . implode(', ', $plan['conflicts']), 'conflicts' => $plan['conflicts']]);
            exit;
        }
        $msg = trim((string)($p['message'] ?? '')) ?: revert_message($plan['commit']);
        api_commit_result(commit_changes($repo, $u, $msg, $plan['changes']), 'nothing to revert (already undone)');
    } catch (ApiError $e) { api_err($e->code, $e->getMessage()); }
}

function api_rollback(?array $u): void {             // POST {repo, commit}
    if (!$u) api_err(401, 'auth required');
    $p = api_body();
    try {
        $repo = require_repo((string)($p['repo'] ?? ''), $u, 'push');
        $plan = rollback_plan($repo, (string)($p['commit'] ?? ''));
        $msg = trim((string)($p['message'] ?? '')) ?: 'Roll back to ' . substr($plan['commit']['hash'], 0, 8);
        api_commit_result(commit_changes($repo, $u, $msg, $plan['changes']), 'already at that state');
    } catch (ApiError $e) { api_err($e->code, $e->getMessage()); }
}

function api_restore(?array $u): void {              // POST {repo, version_id}
    if (!$u) api_err(401, 'auth required');
    $p = api_body();
    try {
        $repo = require_repo((string)($p['repo'] ?? ''), $u, 'push');
        $v = version_row($repo, (int)($p['version_id'] ?? 0));
        $content = $v['action'] === 'delete' ? null : file_content_at((int)$v['id']);
        $msg = trim((string)($p['message'] ?? '')) ?: 'Restore ' . $v['path'] . ' from ' . substr($v['commit_hash'], 0, 8);
        api_commit_result(commit_changes($repo, $u, $msg, [$v['path'] => $content]), 'file is already that version');
    } catch (ApiError $e) { api_err($e->code, $e->getMessage()); }
}

function api_apply_patch(?array $u): void {          // POST {repo, patch, message?, folder?, dry_run?}
    if (!$u) api_err(401, 'auth required');
    $p = api_body();
    try {
        $repo = require_repo((string)($p['repo'] ?? ''), $u, 'push');
        $plan = patch_plan($repo, (string)($p['patch'] ?? ''), normalize_path((string)($p['folder'] ?? '')));
        $files = array_map(function ($r) { return ['path' => $r['path'], 'from' => $r['from'], 'action' => $r['action'], 'error' => $r['error']]; }, $plan['files']);
        if (!$plan['ok']) {
            http_response_code(409); header('Content-Type: application/json');
            echo json_encode(['ok' => false, 'error' => $plan['error'] ?: 'patch does not apply', 'files' => $files]);
            exit;
        }
        if (!empty($p['dry_run'])) api_out(['ok' => true, 'dry_run' => true, 'files' => $files]);
        $res = commit_changes($repo, $u, trim((string)($p['message'] ?? '')) ?: 'Apply patch', $plan['changes']);
        api_out(['ok' => true, 'commit' => $res['commit'], 'applied' => $res['applied'], 'files' => $files]);
    } catch (ApiError $e) { api_err($e->code, $e->getMessage()); }
}

function revert_message(array $c): string {
    $m = trim(strtok((string)$c['message'], "\n"));
    return 'Revert "' . str_cut($m, 80) . '" (' . substr($c['hash'], 0, 8) . ')';
}

/* ========================= COMPACT OLD HISTORY ==============================
   Versions saved before diff storage existed are full copies. Compact goes
   through every file's history and stores each version the way a new push
   would: a small text change as a diff against the version before it, with a
   full copy at least every KEYFRAME_EVERY versions. One file at a time, in a
   transaction; every changed version is rebuilt from the database and checked
   against its sha256 before the transaction is committed, otherwise that
   file is left exactly as it was. File contents never change - only how they
   are stored (an old whole-file "diff" of a big file is replaced by the real,
   shorter one). Admin -> Compact, or on the command line:
       php index.php compact [--vacuum]
=========================================================================== */

function set_setting(string $k, string $v): void { q('INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)', [$k, $v]); }

// rebuild a version straight from the database (no cache): its full copy + the diffs after it
function version_text_uncached(int $vid): ?string {
    $diffs = []; $cur = $vid;
    for ($i = 0; $i <= KEYFRAME_EVERY + 1; $i++) {
        $v = one('SELECT action, content, diff, base_id FROM file_versions WHERE id = ?', [$cur]);
        if (!$v || $v['action'] === 'delete') return null;
        if ($v['base_id'] === null) {
            if ($v['content'] === null) return null;
            $text = dec_data($v['content']);
            foreach (array_reverse($diffs) as $d) {
                $r = apply_unified_diff($text, parse_unified_diff($d));
                if (!$r['ok']) return null;
                $text = $r['text'];
            }
            return $text;
        }
        if ($v['diff'] === null) return null;
        $diffs[] = dec_data($v['diff']);
        $cur = (int)$v['base_id'];
    }
    return null;                                              // chain longer than allowed
}

// one file's whole history -> ['diffs' => full copies now stored as diffs, 'full' => turned (back) into full copies, 'error' => '']
function compact_path(int $repoId, string $path): array {
    $res = ['diffs' => 0, 'full' => 0, 'error' => ''];
    $pdo = db();
    $pdo->exec('BEGIN IMMEDIATE');
    try {
        $rows = all('SELECT id, action, base_id, chain, sha, size, (content IS NULL) AS nocontent FROM file_versions
                     WHERE repo_id = ? AND path = ? ORDER BY id', [$repoId, $path]);
        $prevId = null; $prevText = null; $prevChain = 0;
        foreach ($rows as $v) {
            $vid = (int)$v['id'];
            if ($v['action'] === 'delete') { $prevId = null; $prevText = null; $prevChain = 0; continue; }
            $text = version_text_uncached($vid);
            if ($text === null || ($v['sha'] !== null && $v['sha'] !== '' && hash('sha256', $text) !== $v['sha']))
                throw new RuntimeException("version $vid can't be rebuilt exactly");
            // store it as a diff? same rules as store_version() for a new push
            $useDiff = null; $diffChanged = false;
            if ($v['action'] === 'modify' && $prevText !== null && $prevChain + 1 < KEYFRAME_EVERY
                && strlen($text) <= DIFF_MAX_BYTES && strlen($prevText) <= DIFF_MAX_BYTES && !is_binary($text) && !is_binary($prevText)) {
                $stored = val('SELECT diff FROM file_versions WHERE id = ?', [$vid]);
                $cands = [];
                if ($stored !== null) $cands[] = [dec_data($stored), false];
                $cands[] = null;                                      // = make a fresh diff if the stored one doesn't fit
                foreach ($cands as $c) {
                    if ($c === null) $c = [make_unified_diff($prevText, $text, $path), true];
                    [$d, $fresh] = $c;
                    if ($d === '' || strlen($d) > DELTA_MAX_BYTES || strlen($d) >= strlen($text)) continue;
                    $r = apply_unified_diff($prevText, parse_unified_diff($d));
                    if ($r['ok'] && $r['text'] === $text) { $useDiff = $d; $diffChanged = $fresh; break; }
                }
            }
            $changed = false;
            if ($useDiff !== null) {
                $chain = $prevChain + 1;
                if ($v['base_id'] === null || (int)$v['base_id'] !== $prevId || (int)$v['chain'] !== $chain || $diffChanged) {
                    if ($diffChanged) q('UPDATE file_versions SET content = NULL, diff = ?, base_id = ?, chain = ? WHERE id = ?', [enc_data($useDiff), $prevId, $chain, $vid]);
                    else              q('UPDATE file_versions SET content = NULL, base_id = ?, chain = ? WHERE id = ?', [$prevId, $chain, $vid]);
                    if ($v['base_id'] === null) $res['diffs']++;
                    $changed = true;
                }
                $prevChain = $chain;
            } else {
                if ($v['base_id'] !== null || (int)$v['nocontent'] === 1) {     // a diff that has to become a full copy (keyframe)
                    q('UPDATE file_versions SET content = ?, base_id = NULL, chain = 0 WHERE id = ?', [enc_data($text), $vid]);
                    $res['full']++; $changed = true;
                }
                $prevChain = 0;
            }
            if ($changed && version_text_uncached($vid) !== $text) throw new RuntimeException("version $vid didn't rebuild after the change");
            $prevId = $vid; $prevText = $text;
        }
        $pdo->exec('COMMIT');
    } catch (Throwable $ex) {
        $pdo->exec('ROLLBACK');
        $res = ['diffs' => 0, 'full' => 0, 'error' => $ex->getMessage()];
    }
    return $res;
}

function compact_storage_bytes(): int {          // what the stored file data takes (encrypted), before VACUUM gives space back
    return (int)val('SELECT COALESCE(SUM(LENGTH(CAST(content AS BLOB))), 0) + COALESCE(SUM(LENGTH(CAST(diff AS BLOB))), 0) FROM file_versions');
}
function compact_state(): ?array { $s = json_decode(setting('compact_state', ''), true); return is_array($s) ? $s : null; }
function compact_start(): array {
    $st = ['repo' => 0, 'path' => '', 'paths' => 0, 'diffs' => 0, 'full' => 0, 'errors' => [], 'done' => false,
           'started' => time(), 'finished' => 0, 'bytes_before' => compact_storage_bytes(), 'bytes_after' => 0,
           'total_paths' => (int)val('SELECT COUNT(*) FROM (SELECT 1 FROM file_versions GROUP BY repo_id, path)')];
    set_setting('compact_state', json_encode($st));
    return $st;
}
// work for about $seconds, then save where it got to (the next call carries on from there)
function compact_batch(float $seconds): array {
    $st = compact_state() ?: compact_start();
    if ($st['done']) return $st;
    ensure_memory();
    $t0 = microtime(true);
    while (microtime(true) - $t0 < $seconds) {
        $n = one('SELECT repo_id, path FROM file_versions WHERE (repo_id = ? AND path > ?) OR repo_id > ? ORDER BY repo_id, path LIMIT 1',
                 [$st['repo'], $st['path'], $st['repo']]);
        if (!$n) { $st['done'] = true; $st['finished'] = time(); $st['bytes_after'] = compact_storage_bytes(); break; }
        $r = compact_path((int)$n['repo_id'], (string)$n['path']);
        $st['repo'] = (int)$n['repo_id']; $st['path'] = (string)$n['path']; $st['paths']++;
        $st['diffs'] += $r['diffs']; $st['full'] += $r['full'];
        if ($r['error'] !== '' && count($st['errors']) < 50) {
            $rn = val('SELECT u.username || \'/\' || r.name FROM repos r JOIN users u ON u.id = r.owner_id WHERE r.id = ?', [$st['repo']]);
            $st['errors'][] = $rn . ': ' . $st['path'] . ' - ' . $r['error'] . ' (left as it was)';
        }
    }
    set_setting('compact_state', json_encode($st));
    return $st;
}
function compact_vacuum(): array {
    $f = DATA_DIR . '/vault.db';
    clearstatcache(); $before = is_file($f) ? filesize($f) : 0;
    db()->exec('PRAGMA wal_checkpoint(TRUNCATE)');
    db()->exec('VACUUM');
    db()->exec('PRAGMA wal_checkpoint(TRUNCATE)');
    clearstatcache(); $after = is_file($f) ? filesize($f) : 0;
    return [$before, $after];
}

function view_admin_compact(): void {
    page_head('Compact');
    admin_tabs('compact');
    $st = compact_state();
    $cand = (int)val("SELECT COUNT(*) FROM file_versions WHERE action = 'modify' AND base_id IS NULL AND size <= ?", [DIFF_MAX_BYTES]);
    $f = DATA_DIR . '/vault.db'; clearstatcache();
    echo '<div class="panel"><h2 class="sub">Compact old history</h2>'
       . '<p>Versions saved before diff storage are full copies of the file. Compact stores each of them the way a new push would: '
       . 'a small text change as just the diff to the version before it, with a full copy every ' . KEYFRAME_EVERY . 'th version. '
       . 'File contents never change: every version, download and pull gives exactly the same files. One visible difference: '
       . 'where an old diff of a big file showed the whole file as replaced, it now shows just the lines that changed. '
       . 'Every file is checked (sha256) before its change is saved; anything that does not check out is left as it was.</p>'
       . '<p>Changed versions stored as full copies: <b>' . $cand . '</b> <span class="muted">(after a Compact, what is left are the every-' . KEYFRAME_EVERY . 'th copies, '
       . 'binary files and changes too small to gain from a diff)</span> &middot; versions stored as diffs: <b>'
       . (int)val('SELECT COUNT(*) FROM file_versions WHERE base_id IS NOT NULL') . '</b> &middot; database file: <b>'
       . (is_file($f) ? fmt_bytes(filesize($f)) : '0') . '</b></p>'
       . '<p class="muted">Big databases: you can also run it on the server with <code>php index.php compact --vacuum</code>.</p>';
    if ($st && !$st['done']) {
        $pct = $st['total_paths'] ? min(100, (int)round(100 * $st['paths'] / $st['total_paths'])) : 0;
        echo '<div class="flash ok">Working... ' . $st['paths'] . ' of ' . $st['total_paths'] . ' files (' . $pct . '%) &middot; '
           . $st['diffs'] . ' versions now stored as diffs</div>'
           . '<form method="post" action="?r=admin_compact" id="cont">' . csrf_field() . '<input type="hidden" name="act" value="continue">'
           . '<button class="btn" type="submit">Continue</button> <span class="muted">(carries on by itself while this page is open)</span></form>'
           . '<script>setTimeout(function(){document.getElementById("cont").submit();}, 300);</script>';
    } else {
        if ($st && $st['done']) {
            echo '<div class="flash ok">Last run ' . timeago((int)$st['finished']) . ': ' . $st['paths'] . ' files checked, <b>' . $st['diffs']
               . '</b> versions now stored as diffs' . ($st['full'] ? ', ' . $st['full'] . ' turned into full copies (every ' . KEYFRAME_EVERY . 'th)' : '')
               . '. File data: ' . fmt_bytes((int)$st['bytes_before']) . ' &rarr; <b>' . fmt_bytes((int)$st['bytes_after']) . '</b>.</div>';
            foreach ($st['errors'] as $er) echo '<div class="flash warn">' . e($er) . '</div>';
        }
        echo '<form method="post" action="?r=admin_compact" class="inline">' . csrf_field() . '<input type="hidden" name="act" value="start">'
           . '<button class="btn" type="submit">' . ($st ? 'Run again' : 'Compact now') . '</button></form> ';
        echo '<form method="post" action="?r=admin_compact" class="inline" onsubmit="return confirm(\'VACUUM rewrites the whole database file. It needs free disk space about the size of the database, and pushes wait while it runs. Go?\')">'
           . csrf_field() . '<input type="hidden" name="act" value="vacuum"><button class="btn secondary" type="submit">Give the space back to the disk (VACUUM)</button></form>'
           . '<p class="muted">The database file only shrinks after VACUUM; until then SQLite reuses the freed space for new data.</p>';
    }
    echo '</div>';
    page_foot();
}
function do_admin_compact(): void {
    @set_time_limit(120);
    $act = (string)($_POST['act'] ?? '');
    if ($act === 'start') { compact_start(); compact_batch(8); }
    elseif ($act === 'continue') compact_batch(8);
    elseif ($act === 'vacuum') { [$b, $a] = compact_vacuum(); flash('VACUUM done: database file ' . fmt_bytes($b) . ' -> ' . fmt_bytes($a) . '.'); }
    redirect(url('admin_compact'));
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
    if (!$repo || !can_manage($repo, $u)) redirect(url('home'));
    q('UPDATE repos SET is_private = 1 - is_private WHERE id = ?', [$repo['id']]);
    redirect(url('repo', ['name' => $repo['owner'] . '/' . $repo['name']]));
}

function do_repo_delete(): void {
    $repo = resolve_repo($_POST['name'] ?? '');
    $u = current_user();
    if (!$repo || !can_manage($repo, $u)) redirect(url('home'));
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
       . ($r['is_private'] ? ' <span class="badge">private</span>' : '')
       . (isset($r['access']) ? ' <span class="badge">' . ($r['access'] === 'write' ? 'read + write' : 'read only') . '</span>' : '') . '</div>'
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
        $shared = all('SELECT r.*, u.username AS owner, m.access FROM repo_members m JOIN repos r ON r.id = m.repo_id
                       JOIN users u ON u.id = r.owner_id WHERE m.user_id = ? ORDER BY r.updated_at DESC', [$u['id']]);
        if ($shared) {
            echo '<h2 class="sub">Shared with you</h2><div class="grid">';
            foreach ($shared as $r) repo_card($r);
            echo '</div>';
        }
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

function breadcrumbs(string $owner, string $name, string $path, array $extra = []): void {
    echo '<div class="crumbs"><a href="' . e(url('repo', ['name' => "$owner/$name"] + $extra)) . '">' . e($owner . '/' . $name) . '</a>';
    if ($path !== '') {
        $acc = '';
        foreach (explode('/', $path) as $seg) {
            $acc = $acc === '' ? $seg : $acc . '/' . $seg;
            echo ' / <a href="' . e(url('repo', ['name' => "$owner/$name", 'path' => $acc] + $extra)) . '">' . e($seg) . '</a>';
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
    $at = null; $extra = [];
    if (($_GET['at'] ?? '') !== '') {                 // the repository as it was right after an older commit
        $at = one('SELECT c.*, u.username FROM commits c LEFT JOIN users u ON u.id = c.user_id WHERE c.repo_id = ? AND c.hash = ?', [$repo['id'], (string)$_GET['at']]);
        if (!$at) not_found();
        $extra = ['at' => $at['hash']];
        $rows = tree_rows((int)$repo['id'], (int)$at['id']);
    }
    $fileRow = null;
    foreach ($rows as $fr) if ($fr['path'] === $path) { $fileRow = $fr; break; }

    page_head($full);
    echo '<div class="repohead"><h1>' . e($full) . ($repo['is_private'] ? ' <span class="badge">private</span>' : '') . '</h1>';
    if ($repo['description'] !== '') echo '<div class="desc">' . e($repo['description']) . '</div>';
    $here = $fileRow !== null ? (strpos($path, '/') !== false ? dirname($path) : '') : $path;
    echo '<div class="repoactions">'
       . '<a class="btn small" href="' . e(url('history', ['name' => $full])) . '">History</a> '
       . '<a class="btn small" href="' . e(url('search', ['name' => $full])) . '">Search</a> '
       . (class_exists('ZipArchive') ? '<a class="btn small secondary" href="' . e(url('zip', ['name' => $full])) . '">Download ZIP</a> ' : '')
       . '<a class="btn small secondary" href="' . e(url('export', ['name' => $full])) . '" title="One .sqlite file with every commit and every version of every file">Download with history</a> ';
    $nd = count(dup_groups((int)$repo['id']));
    if ($nd) echo '<a class="btn small secondary" href="' . e(url('dups', ['name' => $full])) . '">Duplicates (' . $nd . ')</a> ';
    $acc = repo_access($repo, $u);
    if ($acc === 'read' || $acc === 'write')
        echo '<span class="pill ok" title="Shared with you by ' . e($repo['owner']) . '">shared with you: ' . ($acc === 'write' ? 'read + write' : 'read only') . '</span> '
           . post_button('members', ['name' => $full, 'act' => 'leave'], 'Leave', 'btn small secondary', 'Remove yourself from ' . $full . '?') . ' ';
    if (can_push($repo, $u)) {
        echo '<a class="btn small" href="' . e(url('upload', ['name' => $full, 'path' => $here])) . '">Upload files</a> '
           . '<a class="btn small" href="' . e(url('edit', ['name' => $full, 'path' => $here, 'new' => 1])) . '">New file</a> '
           . '<a class="btn small" href="' . e(url('patch', ['name' => $full])) . '">Apply patch</a> '
           . ($here !== '' ? '<a class="btn small secondary" href="' . e(url('move', ['name' => $full, 'path' => $here])) . '">Rename / move folder</a> ' : '');
    }
    if (can_manage($repo, $u)) {
        $nm = (int)val('SELECT COUNT(*) FROM repo_members WHERE repo_id = ?', [$repo['id']]);
        echo '<a class="btn small secondary" href="' . e(url('members', ['name' => $full])) . '">Collaborators (' . $nm . ')</a> ';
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

    breadcrumbs($repo['owner'], $repo['name'], $path, $extra);

    if ($at) {
        $isHead = $at['hash'] === $repo['head_commit'];
        echo '<div class="verbar">Files as they were at commit <a href="' . e(url('commit', ['name' => $full, 'hash' => $at['hash']])) . '"><code>'
           . e(substr($at['hash'], 0, 8)) . '</code></a> &ldquo;' . e(str_cut(strtok((string)$at['message'], "\n"), 80)) . '&rdquo; &middot; '
           . e($at['username'] ?? '?') . ' &middot; ' . date('Y-m-d H:i', (int)$at['created_at']) . ($isHead ? ' &middot; <strong>this is the latest commit</strong>' : '')
           . ' <a class="btn small secondary" href="' . e(url('repo', ['name' => $full, 'path' => $path])) . '">Back to latest</a>'
           . ' <a class="btn small secondary" href="' . e(url('commit', ['name' => $full, 'hash' => $at['hash']])) . '">Changes in this commit</a>'
           . (class_exists('ZipArchive') ? ' <a class="btn small" href="' . e(url('zip', ['name' => $full, 'at' => $at['hash']])) . '">Download ZIP of this state</a>' : '')
           . ((!$isHead && can_push($repo, $u)) ? ' ' . post_button('rollback', ['name' => $full, 'hash' => $at['hash']], 'Roll back repo to here', 'btn small danger',
                 'Put ALL files back the way they were after this commit? Later commits stay in History and can be restored.') : '')
           . '</div>';
        if ($fileRow !== null) render_file($fileRow, $path, $full, null, (int)$fileRow['version_id']);
        else { render_dir($rows, $path, $full, $extra); if ($path === '') render_readme($repo, $rows); }
        page_foot();
        return;
    }

    $vid = (int)($_GET['v'] ?? 0);
    if ($vid > 0) {
        $v = one('SELECT fv.*, c.created_at AS ctime FROM file_versions fv JOIN commits c ON c.hash = fv.commit_hash
                  WHERE fv.id = ? AND fv.repo_id = ? AND fv.path = ?', [$vid, $repo['id'], $path]);
        if (!$v || $v['action'] === 'delete') { echo '<div class="panel muted">That version has no content (deleted).</div>'; page_foot(); return; }
        $isCur = $fileRow !== null && (int)$fileRow['version_id'] === $vid;
        echo '<div class="verbar">Version from commit <a href="' . e(url('commit', ['name' => $full, 'hash' => $v['commit_hash']])) . '"><code>'
           . e(substr($v['commit_hash'], 0, 8)) . '</code></a> &middot; ' . date('Y-m-d H:i', (int)$v['ctime'])
           . ($isCur ? ' &middot; <strong>this is the current version</strong>' : '')
           . ' <a class="btn small secondary" href="' . e(url('repo', ['name' => $full, 'path' => $path])) . '">Current version</a>'
           . ((!$isCur && can_push($repo, $u)) ? ' ' . post_button('restore', ['name' => $full, 'vid' => $vid], 'Restore this version', 'btn small', 'Make this the current version of ' . $path . '? (saved as a new commit)') : '')
           . '</div>';
        render_file(['version_id' => $vid, 'size' => $v['size'], 'sha' => $v['sha']], $path, $full, null, $vid);
    } elseif ($fileRow !== null) {
        render_file($fileRow, $path, $full, can_push($repo, $u) ? $repo : null);
    } else {
        render_dir($rows, $path, $full);
        if ($path === '') render_readme($repo, $rows);
    }
    page_foot();
}

function render_dir(array $rows, string $path, string $full, array $extra = []): void {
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
        echo '<tr><td colspan="3"><a href="' . e(url('repo', ['name' => $full, 'path' => $up] + $extra)) . '">..</a></td></tr>';
    }
    foreach (array_keys($dirs) as $d) {
        $p = $prefix . $d;
        echo '<tr><td class="icon">&#128193;</td><td><a href="' . e(url('repo', ['name' => $full, 'path' => $p] + $extra)) . '">' . e($d) . '/</a></td><td></td></tr>';
    }
    foreach ($files as $fp => $fr) {
        echo '<tr><td class="icon">&#128196;</td><td><a href="' . e(url('repo', ['name' => $full, 'path' => $fp] + $extra)) . '">' . e(basename($fp)) . '</a></td>'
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

function render_file(array $fileRow, string $path, string $full, ?array $editRepo = null, int $vid = 0): void {
    $content = file_content_at((int)$fileRow['version_id']);
    if ($content === null) { echo '<div class="panel">File content unavailable.</div>'; return; }
    $editable = $editRepo !== null && !is_binary($content) && strlen($content) <= 1048576;
    echo '<div class="filemeta"><a class="btn small" href="' . e(url('raw', ['name' => $full, 'path' => $path] + ($vid ? ['v' => $vid] : []))) . '">Raw</a> '
       . '<a class="btn small" href="' . e(url('history', ['name' => $full, 'path' => $path])) . '">File history</a> '
       . ($editable ? '<a class="btn small" href="' . e(url('edit', ['name' => $full, 'path' => $path])) . '">Edit</a> ' : '')
       . ($editRepo !== null ? '<a class="btn small secondary" href="' . e(url('upload', ['name' => $full, 'path' => strpos($path, '/') !== false ? dirname($path) : ''])) . '">Upload new version</a> '
                             . '<a class="btn small secondary" href="' . e(url('move', ['name' => $full, 'path' => $path])) . '">Rename / move</a> '
                             . post_button('file_delete', ['name' => $full, 'path' => $path], 'Delete', 'btn small danger', 'Delete ' . $path . '? (you can restore it from History)') . ' ' : '')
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
    ensure_memory();
    $repo = resolve_repo($_GET['name'] ?? '');
    if (!$repo || !can_view($repo, current_user())) not_found();
    $path = normalize_path($_GET['path'] ?? '');
    $vid = (int)($_GET['v'] ?? 0);
    $f = $vid > 0 ? one('SELECT id AS version_id FROM file_versions WHERE id = ? AND repo_id = ? AND path = ?', [$vid, $repo['id'], $path])
                  : one('SELECT * FROM files WHERE repo_id = ? AND path = ?', [$repo['id'], $path]);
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
    $owner = can_push($repo, current_user());
    page_head('History · ' . $full);
    breadcrumbs($repo['owner'], $repo['name'], $path);
    if ($owner) echo '<p class="muted">' . ($path !== '' ? '"Restore" makes that version the current one.' : '"Roll back to here" puts every file back the way it was after that commit.')
                    . ' Both are saved as a new commit, so they can be undone too.</p>';
    echo '<div class="panel pad0"><table class="list"><tbody>';
    $rows = [];
    if ($path !== '') {
        $curVid = (int)val('SELECT version_id FROM files WHERE repo_id = ? AND path = ?', [$repo['id'], $path]);
        // the history follows the file back through renames: after its "moved from" version come the versions under its old name
        $rows = []; $p = $path; $before = PHP_INT_MAX;
        for ($hop = 0; $hop < 25 && $p !== '' && count($rows) < 200; $hop++) {
            $part = all('SELECT fv.id, fv.action, fv.created_at, fv.moved_from, fv.moved_to, c.hash, c.message, u.username
                         FROM file_versions fv JOIN commits c ON c.hash = fv.commit_hash
                         LEFT JOIN users u ON u.id = c.user_id
                         WHERE fv.repo_id = ? AND fv.path = ? AND fv.id < ? ORDER BY fv.id DESC LIMIT 200', [$repo['id'], $p, $before]);
            $next = '';
            foreach ($part as $v) {
                if ($hop > 0 && $v['action'] === 'delete' && !empty($v['moved_to'])) continue;   // the "moved away" half of the same move
                $v['_path'] = $p; $rows[] = $v;
                if (!empty($v['moved_from'])) { $next = $v['moved_from']; $before = (int)$v['id']; break; }
            }
            $p = $next;
        }
        echo '<tr><th colspan="5">History of ' . e($path) . '</th></tr>';
        foreach ($rows as $v) {
            $acts = '';
            if ($v['action'] !== 'delete') {
                $acts .= '<a class="btn small secondary" href="' . e(url('repo', ['name' => $full, 'path' => $v['_path'], 'v' => $v['id']])) . '">View</a>';
                if ((int)$v['id'] === $curVid) $acts .= ' <span class="badge">current</span>';
                elseif ($owner && $v['_path'] === $path) $acts .= post_button('restore', ['name' => $full, 'vid' => $v['id']], 'Restore', 'btn small', 'Make this the current version of ' . $path . '?');
            }
            if (!empty($v['moved_from'])) $v['message'] .= ' (moved here from ' . $v['moved_from'] . ')';
            if ($v['_path'] !== $path) $v['message'] = '[' . $v['_path'] . '] ' . $v['message'];
            echo '<tr><td><a href="' . e(url('commit', ['name' => $full, 'hash' => $v['hash']])) . '"><code>' . e(substr($v['hash'], 0, 8)) . '</code></a></td>'
               . '<td>' . e($v['message']) . '</td><td>' . e($v['username'] ?? '?') . '</td>'
               . '<td class="num">' . timeago((int)$v['created_at']) . ' <span class="badge">' . e($v['action']) . '</span></td>'
               . '<td class="acts">' . $acts . '</td></tr>';
        }
    } else {
        $rows = all('SELECT c.*, u.username FROM commits c LEFT JOIN users u ON u.id = c.user_id
                     WHERE c.repo_id = ? ORDER BY c.id DESC LIMIT 200', [$repo['id']]);
        echo '<tr><th colspan="5">Commits</th></tr>';
        foreach ($rows as $i => $c) {
            $acts = '<a class="btn small secondary" href="' . e(url('repo', ['name' => $full, 'at' => $c['hash']])) . '">Browse</a>';
            if ($owner) {
                $acts .= post_button('revert', ['name' => $full, 'hash' => $c['hash']], 'Revert', 'btn small secondary', 'Undo the changes of this one commit? (saved as a new commit)');
                if ($i > 0) $acts .= post_button('rollback', ['name' => $full, 'hash' => $c['hash']], 'Roll back to here', 'btn small danger',
                                                'Put ALL files back the way they were after this commit? Later commits stay in History and can be restored.');
                else $acts .= ' <span class="badge">latest</span>';
            }
            echo '<tr><td><a href="' . e(url('commit', ['name' => $full, 'hash' => $c['hash']])) . '"><code>' . e(substr($c['hash'], 0, 8)) . '</code></a></td>'
               . '<td>' . e($c['message']) . '</td><td>' . e($c['username'] ?? '?') . '</td>'
               . '<td class="num">' . timeago((int)$c['created_at']) . '</td><td class="acts">' . $acts . '</td></tr>';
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
       . ' &middot; parent <code>' . e(substr((string)$c['parent'], 0, 10)) . '</code></div>';
    echo '<div class="repoactions"><a class="btn small" href="' . e(url('repo', ['name' => $full, 'at' => $c['hash']])) . '">Browse files at this commit</a> '
       . (class_exists('ZipArchive') ? '<a class="btn small secondary" href="' . e(url('zip', ['name' => $full, 'at' => $c['hash']])) . '">Download ZIP of this state</a>' : '')
       . '</div>';
    if (can_push($repo, current_user())) {
        echo '<div class="repoactions">'
           . post_button('revert', ['name' => $full, 'hash' => $c['hash']], 'Revert this commit', 'btn small', 'Undo the changes of this commit? (saved as a new commit)') . ' '
           . post_button('rollback', ['name' => $full, 'hash' => $c['hash']], 'Roll back repo to here', 'btn small danger',
                         'Put ALL files back the way they were after this commit? Later commits stay in History and can be restored.')
           . '</div>';
    }
    echo '</div>';
    $vers = all('SELECT * FROM file_versions WHERE repo_id = ? AND commit_hash = ? ORDER BY path', [$repo['id'], $c['hash']]);
    foreach ($vers as $v) {
        echo '<div class="panel pad0"><div class="filehead"><code>' . e($v['path']) . '</code> <span class="badge">' . e($v['action']) . '</span>'
           . ($v['action'] !== 'delete' ? ' <a class="mini" href="' . e(url('repo', ['name' => $full, 'path' => $v['path'], 'v' => $v['id']])) . '">view file</a>' : '') . '</div>';
        $big = $v['action'] !== 'delete' && $v['diff'] === null && (int)$v['size'] > 1048576;
        $vc = ($v['action'] !== 'delete' && !$big) ? (string)file_content_at((int)$v['id']) : '';
        if ($big) {
            echo '<div class="muted pad">Large file, ' . fmt_bytes((int)$v['size']) . ' (too big to show here: use "view file" / Raw).</div>';
        } elseif ($v['action'] !== 'delete' && is_binary($vc)) {
            echo '<div class="muted pad">Binary file, ' . fmt_bytes(strlen($vc)) . '.</div>';
        } elseif ($v['action'] === 'delete') {
            $prev = one('SELECT id, size FROM file_versions WHERE repo_id = ? AND path = ? AND id < ? AND action != \'delete\' ORDER BY id DESC LIMIT 1',
                        [$repo['id'], $v['path'], $v['id']]);
            if ($prev && (int)$prev['size'] > 1048576) $prev = null;      // large: just say deleted
            $pc = $prev ? (string)file_content_at((int)$prev['id']) : '';
            echo ($prev && !is_binary($pc)) ? content_block($pc, 'delbg') : '<div class="muted pad">Deleted.</div>';
        } elseif ($v['diff'] !== null) {
            echo diff_html(dec_data($v['diff']));
        } else {
            echo content_block($vc, 'addbg');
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
                          WHERE r.is_private = 0 OR r.owner_id = ? OR r.id IN (SELECT repo_id FROM repo_members WHERE user_id = ?)
                          ORDER BY r.updated_at DESC LIMIT 40', [$u['id'], $u['id']]);
        } else {
            $repos = all('SELECT r.*, u.username AS owner FROM repos r JOIN users u ON u.id=r.owner_id
                          WHERE r.is_private = 0 ORDER BY r.updated_at DESC LIMIT 40');
        }
        $hits = 0; $shown = 0;
        foreach ($repos as $rp) {
            $files = all('SELECT f.path, f.size, f.version_id FROM files f
                          WHERE f.repo_id = ? AND f.size < 524288 ORDER BY f.path', [$rp['id']]);
            $repoHits = '';
            foreach ($files as $f) {
                $c = (string)file_content_at((int)$f['version_id']);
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

/* ---- web: upload, patch, edit, revert ---- */

function owner_repo(string $full): array {
    $repo = resolve_repo($full);
    if (!$repo || !can_push($repo, current_user())) not_found();
    return $repo;
}

function repo_full(array $repo): string { return $repo['owner'] . '/' . $repo['name']; }

function after_commit(array $repo, array $res, string $nothing): void {
    if ($res['commit'] === null) { flash($nothing, 'err'); redirect(url('repo', ['name' => repo_full($repo)])); }
    $n = count($res['applied']);
    flash('Saved as commit ' . substr($res['commit'], 0, 8) . " ($n file" . ($n === 1 ? '' : 's') . '). Changed your mind? Use "Revert this commit" below.');
    redirect(url('commit', ['name' => repo_full($repo), 'hash' => $res['commit']]));
}

function upload_err_text(int $e): string {
    switch ($e) {
        case UPLOAD_ERR_INI_SIZE: case UPLOAD_ERR_FORM_SIZE: return 'bigger than the server upload limit (' . ini_get('upload_max_filesize') . ')';
        case UPLOAD_ERR_PARTIAL: return 'upload interrupted';
        default: return 'upload failed (error ' . $e . ')';
    }
}

function skip_upload_path(string $p): bool {
    return (bool)preg_match('#(^|/)(\.git|\.vault|__MACOSX)(/|$)#', $p) || basename($p) === '.DS_Store';
}

function do_upload(): void {
    ensure_memory();
    $repo = owner_repo($_POST['name'] ?? '');
    $back = url('upload', ['name' => repo_full($repo), 'path' => $_POST['dir'] ?? '']);
    $rawDir = trim((string)($_POST['dir'] ?? ''));
    $dir = normalize_path($rawDir);
    if ($rawDir !== '' && $dir === '') { flash('Invalid folder name.', 'err'); redirect($back); }
    $pre = $dir === '' ? '' : $dir . '/';
    $unzip = !empty($_POST['unzip']) && class_exists('ZipArchive');
    $changes = []; $errs = []; $total = 0;
    $add = function (string $rel, string $data) use (&$changes, &$errs, &$total, $pre) {
        $p = normalize_path($pre . $rel);
        if ($p === '') { $errs[] = $rel . ': invalid name'; return; }
        if (skip_upload_path($p)) return;
        if (strlen($data) > MAX_FILE_BYTES) { $errs[] = $p . ': bigger than ' . fmt_bytes(MAX_FILE_BYTES); return; }
        $total += strlen($data);
        $changes[$p] = $data;
    };
    foreach (['files', 'folder'] as $field) {
        if (empty($_FILES[$field]['name'])) continue;
        $F = $_FILES[$field];
        foreach ((array)$F['name'] as $k => $name) {
            $err = (int)((array)$F['error'])[$k];
            if ($err === UPLOAD_ERR_NO_FILE) continue;
            if ($err !== UPLOAD_ERR_OK) { $errs[] = $name . ': ' . upload_err_text($err); continue; }
            $tmp = ((array)$F['tmp_name'])[$k];
            if (!is_uploaded_file($tmp)) continue;
            $rel = ($field === 'folder' && isset($F['full_path'])) ? (string)((array)$F['full_path'])[$k] : (string)$name;
            if ($unzip && preg_match('/\.zip$/i', $name)) {
                $z = new ZipArchive();
                if ($z->open($tmp) !== true) { $errs[] = $name . ': not a valid zip'; continue; }
                for ($i = 0; $i < $z->numFiles; $i++) {
                    $st = $z->statIndex($i);
                    if (!$st || substr($st['name'], -1) === '/') continue;
                    if ($st['size'] > MAX_FILE_BYTES) { $errs[] = $st['name'] . ': bigger than ' . fmt_bytes(MAX_FILE_BYTES); continue; }
                    if ($total + $st['size'] > MAX_UPLOAD_BYTES) { $errs[] = 'zip too big in total'; break; }
                    $add($st['name'], (string)$z->getFromIndex($i));
                }
                $z->close();
            } else {
                $add($rel, (string)file_get_contents($tmp));
            }
            if ($total > MAX_UPLOAD_BYTES) { $errs[] = 'more than ' . fmt_bytes(MAX_UPLOAD_BYTES) . ' in one upload'; break 2; }
        }
    }
    if ($errs && ($total > MAX_UPLOAD_BYTES || !$changes)) { flash('Nothing uploaded: ' . implode('; ', array_slice($errs, 0, 8)), 'err'); redirect($back); }
    if (!$changes) { flash('Choose at least one file.', 'err'); redirect($back); }
    if ($errs) flash('Skipped: ' . implode('; ', array_slice($errs, 0, 8)), 'err');
    // duplicate detection: same content already somewhere else in the repo
    $moved = !empty($_POST['moved']);
    $bySha = [];
    foreach (current_tree((int)$repo['id']) as $p => $row) if ((int)$row['size'] > 0) $bySha[$row['sha']][] = $p;
    $dupNotes = []; $movedList = [];
    foreach ($changes as $p => $data) {
        if ($data === null || $data === '') continue;
        foreach ($bySha[hash('sha256', $data)] ?? [] as $other) {
            if ($other === $p || array_key_exists($other, $changes)) continue;
            if ($moved && basename($other) === basename($p)) { $changes[$other] = null; $movedList[] = "$other → $p"; }
            else $dupNotes[] = "$p = $other";
        }
    }
    $msg = trim((string)($_POST['message'] ?? '')) ?: ($movedList ? 'Move ' : 'Upload ') . (count($changes) - count($movedList) === 1 ? array_keys(array_filter($changes, function ($v) { return $v !== null; }))[0] : (count($changes) - count($movedList)) . ' files');
    if ($movedList) flash('Moved (old copy removed): ' . implode('; ', array_slice($movedList, 0, 10)));
    if ($dupNotes) flash('Duplicate content: ' . implode('; ', array_slice($dupNotes, 0, 10)) . (count($dupNotes) > 10 ? ' …' : '')
                       . '. See "Duplicates" on the repository page.', 'warn');
    try { $res = commit_changes($repo, current_user(), $msg, $changes); }
    catch (ApiError $e) { flash($e->getMessage(), 'err'); redirect($back); }
    after_commit($repo, $res, 'Nothing changed: the uploaded files are identical to what is already there.');
}

function view_upload(): void {
    $repo = owner_repo($_GET['name'] ?? '');
    $full = repo_full($repo);
    $dir = normalize_path($_GET['path'] ?? '');
    page_head('Upload · ' . $full);
    breadcrumbs($repo['owner'], $repo['name'], $dir);
    echo '<div class="panel"><h1>Upload files</h1>'
       . '<form method="post" action="?r=upload" enctype="multipart/form-data">' . csrf_field()
       . '<input type="hidden" name="name" value="' . e($full) . '">'
       . '<label>Into folder <input name="dir" value="' . e($dir) . '" placeholder="(top level)"></label>'
       . '<label>Files <input type="file" name="files[]" multiple></label>'
       . '<label>or a whole folder <input type="file" name="folder[]" webkitdirectory directory multiple></label>'
       . (class_exists('ZipArchive') ? '<label class="chk"><input type="checkbox" name="unzip" value="1"> Unpack .zip files into the folder</label>' : '')
       . '<label class="chk"><input type="checkbox" name="moved" value="1"> Moved files: if a file I upload is already in the repo under the same name in another folder, with the same content, remove the old copy</label>'
       . '<label>Commit message <input name="message" placeholder="Upload files"></label>'
       . '<button class="btn" type="submit">Upload</button></form>'
       . '<p class="muted">Files with the same name are replaced (the old version stays in History and can be restored). '
       . 'Limits: ' . fmt_bytes(MAX_FILE_BYTES) . ' per file; the server accepts ' . e(ini_get('upload_max_filesize')) . ' per file and '
       . e(ini_get('post_max_size')) . ' per upload (php.ini). .git, .vault and __MACOSX folders are skipped.</p></div>';
    page_foot();
}

function patch_text_from_post(): string {
    $t = (string)($_POST['patch'] ?? '');
    if (!empty($_FILES['patchfile']['tmp_name']) && is_uploaded_file($_FILES['patchfile']['tmp_name'])) {
        $t = (string)file_get_contents($_FILES['patchfile']['tmp_name']);
    }
    return $t;
}

function view_patch(?array $plan = null, string $text = '', string $msg = '', string $folder = ''): void {
    $repo = owner_repo($_REQUEST['name'] ?? '');
    $full = repo_full($repo);
    page_head('Apply patch · ' . $full);
    breadcrumbs($repo['owner'], $repo['name'], '');
    if ($plan !== null) {
        echo '<div class="panel"><h1>Check result</h1>';
        if ($plan['error'] !== '') echo '<div class="flash err">' . e($plan['error']) . '</div>';
        foreach ($plan['files'] as $f) {
            $label = $f['action'] === 'rename' ? $f['from'] . ' → ' . $f['path'] : $f['path'];
            echo '<div class="panel pad0"><div class="filehead"><code>' . e($label) . '</code> <span class="badge">' . e($f['action']) . '</span> '
               . ($f['error'] === '' ? '<span class="pill ok">applies</span>' : '<span class="pill err">' . e($f['error']) . '</span>') . '</div>';
            if ($f['error'] === '') {
                if ($f['action'] === 'delete') echo '<div class="muted pad">File will be deleted.</div>';
                elseif (strlen((string)$f['after']) <= 400000 && strlen((string)$f['before']) <= 400000)
                    echo diff_html(make_unified_diff((string)$f['before'], (string)$f['after'], $f['path']));
            }
            echo '</div>';
        }
        if ($plan['ok']) {
            echo '<form method="post" action="?r=patch">' . csrf_field()
               . '<input type="hidden" name="name" value="' . e($full) . '"><input type="hidden" name="act" value="apply">'
               . '<input type="hidden" name="folder" value="' . e($folder) . '">'
               . '<textarea name="patch" hidden>' . "\n" . e($text) . '</textarea>'
               . '<label>Commit message <input name="message" value="' . e($msg) . '" placeholder="Apply patch"></label>'
               . '<button class="btn" type="submit">Apply and commit</button></form>';
        } else {
            echo '<p class="muted">Nothing was changed. Fix the patch (or pull the latest files before making it) and check again.</p>';
        }
        echo '</div>';
    }
    echo '<div class="panel"><h1>Apply a patch / diff</h1>'
       . '<form method="post" action="?r=patch" enctype="multipart/form-data">' . csrf_field()
       . '<input type="hidden" name="name" value="' . e($full) . '"><input type="hidden" name="act" value="check">'
       . '<label>Patch file (.diff / .patch) <input type="file" name="patchfile" accept=".diff,.patch,.txt,text/*"></label>'
       . '<label>or paste it <textarea name="patch" rows="12" class="codearea" placeholder="--- a/file.c&#10;+++ b/file.c&#10;@@ -1,3 +1,3 @@">' . "\n" . e($plan === null ? '' : $text) . '</textarea></label>'
       . '<label>Paths in the patch are relative to folder <input name="folder" value="' . e($folder) . '" placeholder="(top level)"></label>'
       . '<label>Commit message <input name="message" value="' . e($msg) . '" placeholder="Apply patch"></label>'
       . '<button class="btn" type="submit">Check patch</button></form>'
       . '<p class="muted">Works with <code>diff -u</code>, <code>git diff</code> / <code>git format-patch</code> and most other unified diffs, '
       . 'one or many files, new / deleted / renamed files. Lines that moved a little are found automatically. '
       . 'You see the result before anything is saved; all files apply or none do.</p></div>';
    page_foot();
}

function do_patch(): void {
    $repo = owner_repo($_POST['name'] ?? '');
    $text = patch_text_from_post();
    $msg = trim((string)($_POST['message'] ?? ''));
    $folder = normalize_path($_POST['folder'] ?? '');
    $plan = patch_plan($repo, $text, $folder);
    if (($_POST['act'] ?? '') === 'apply' && $plan['ok']) {
        try { $res = commit_changes($repo, current_user(), $msg ?: 'Apply patch', $plan['changes']); }
        catch (ApiError $e) { flash($e->getMessage(), 'err'); redirect(url('patch', ['name' => repo_full($repo)])); }
        after_commit($repo, $res, 'Nothing changed: the patch makes no difference.');
    }
    view_patch($plan, $text, $msg, $folder);
}

function view_edit(): void {
    $repo = owner_repo($_GET['name'] ?? '');
    $full = repo_full($repo);
    $path = normalize_path($_GET['path'] ?? '');
    $isNew = !empty($_GET['new']);
    $content = '';
    if (!$isNew) {
        $f = one('SELECT * FROM files WHERE repo_id = ? AND path = ?', [$repo['id'], $path]);
        if (!$f) not_found();
        $content = (string)file_content_at((int)$f['version_id']);
        if (is_binary($content) || strlen($content) > 1048576) { flash('That file can\'t be edited in the browser (binary or over 1 MB). Upload a new version instead.', 'err'); redirect(url('repo', ['name' => $full, 'path' => $path])); }
    }
    page_head(($isNew ? 'New file' : 'Edit ' . $path) . ' · ' . $full);
    breadcrumbs($repo['owner'], $repo['name'], $isNew ? $path : $path);
    echo '<form method="post" action="?r=edit">' . csrf_field()
       . '<input type="hidden" name="name" value="' . e($full) . '">'
       . ($isNew ? '<label>File name <input name="path" required value="' . e($path === '' ? '' : $path . '/') . '" placeholder="folder/file.txt"></label><input type="hidden" name="new" value="1">'
                 : '<input type="hidden" name="path" value="' . e($path) . '"><input type="hidden" name="sha" value="' . e(hash('sha256', $content)) . '">')
       . '<textarea name="content" rows="28" class="codearea" spellcheck="false">' . "\n" . e($content) . '</textarea>'
       . '<label>Commit message <input name="message" placeholder="' . ($isNew ? 'Create file' : 'Edit ' . e($path)) . '"></label>'
       . '<button class="btn" type="submit">Save</button> <a class="btn secondary" href="' . e(url('repo', ['name' => $full, 'path' => $isNew ? $path : $path])) . '">Cancel</a></form>';
    page_foot();
}

function do_edit(): void {
    $repo = owner_repo($_POST['name'] ?? '');
    $full = repo_full($repo);
    $path = normalize_path($_POST['path'] ?? '');
    $isNew = !empty($_POST['new']);
    if ($path === '' || substr((string)($_POST['path'] ?? ''), -1) === '/') { flash('Enter a file name.', 'err'); redirect(url('edit', ['name' => $full, 'new' => 1])); }
    $content = (string)($_POST['content'] ?? '');
    $f = one('SELECT * FROM files WHERE repo_id = ? AND path = ?', [$repo['id'], $path]);
    $old = $f ? (string)file_content_at((int)$f['version_id']) : '';
    if ($isNew && $f) { flash("$path already exists. Open it and use Edit.", 'err'); redirect(url('repo', ['name' => $full, 'path' => $path])); }
    if (!$isNew && !$f) not_found();
    if (!$isNew && ($_POST['sha'] ?? '') !== $f['sha']) {
        flash('Someone changed this file while you were editing. Your text is below; copy it, reload and edit again.', 'err');
    }
    // browsers send textarea text with CRLF: keep the file's own line endings
    if (strpos($old, "\r\n") === false) $content = str_replace("\r\n", "\n", $content);
    if (!$isNew && ($_POST['sha'] ?? '') !== $f['sha']) {
        page_head('Edit conflict · ' . $full);
        echo '<div class="panel"><textarea rows="28" class="codearea" readonly>' . "\n" . e($content) . '</textarea></div>';
        page_foot(); exit;
    }
    try { $res = commit_changes($repo, current_user(), trim((string)($_POST['message'] ?? '')) ?: (($isNew ? 'Create ' : 'Edit ') . $path), [$path => $content]); }
    catch (ApiError $e) { flash($e->getMessage(), 'err'); redirect(url('repo', ['name' => $full])); }
    if ($res['commit'] === null) { flash('No changes to save.'); redirect(url('repo', ['name' => $full, 'path' => $path])); }
    after_commit($repo, $res, '');
}

function view_move(): void {
    $repo = owner_repo($_GET['name'] ?? '');
    $full = repo_full($repo);
    $path = normalize_path($_GET['path'] ?? '');
    $tree = current_tree((int)$repo['id']);
    $isFile = isset($tree[$path]);
    $n = 0; if (!$isFile) foreach ($tree as $p => $_) if (strpos($p, $path . '/') === 0) $n++;
    if ($path === '' || (!$isFile && $n === 0)) not_found();
    page_head('Rename / move ' . $path . ' · ' . $full);
    breadcrumbs($repo['owner'], $repo['name'], $path);
    echo '<form method="post" action="?r=move">' . csrf_field()
       . '<input type="hidden" name="name" value="' . e($full) . '"><input type="hidden" name="from" value="' . e($path) . '">'
       . '<p>' . ($isFile ? 'File <b>' . e($path) . '</b>' : 'Folder <b>' . e($path) . '</b> (' . $n . ' file' . ($n === 1 ? '' : 's') . ')')
       . ' - one commit; the history follows the file' . ($isFile ? '' : 's') . ', nothing is stored twice.</p>'
       . '<label>New path <input name="to" required value="' . e($path) . '" placeholder="folder/new-name' . ($isFile ? '.txt' : '') . '" autofocus></label>'
       . '<label>Commit message <input name="message" placeholder="Move ' . e($path) . ' -> ..."></label>'
       . '<button class="btn" type="submit">Rename / move</button> <a class="btn secondary" href="' . e(url('repo', ['name' => $full, 'path' => $path])) . '">Cancel</a></form>';
    page_foot();
}
function do_move(): void {
    $repo = owner_repo($_POST['name'] ?? '');
    $full = repo_full($repo);
    $from = normalize_path($_POST['from'] ?? ''); $to = normalize_path($_POST['to'] ?? '');
    try {
        $moves = [['from' => $from, 'to' => $to]];
        $pairs = plan_moves($repo, $moves);
        $msg = str_cut(trim((string)($_POST['message'] ?? '')), 1000);
        commit_moves($repo, current_user(), $msg !== '' ? $msg : moves_message($moves, $pairs), $pairs);
        flash('Moved ' . $from . ' -> ' . $to . (count($pairs) > 1 ? ' (' . count($pairs) . ' files)' : '') . '.');
        redirect(url('repo', ['name' => $full, 'path' => $to]));
    } catch (ApiError $e) {
        flash('Can\'t move: ' . $e->getMessage(), 'err');
        redirect(url('move', ['name' => $full, 'path' => $from]));
    }
}

function do_file_delete(): void {
    $repo = owner_repo($_POST['name'] ?? '');
    $path = normalize_path($_POST['path'] ?? '');
    $prefix = $path . '/';
    $changes = [];
    foreach (current_tree((int)$repo['id']) as $p => $row) if ($p === $path || strpos($p, $prefix) === 0) $changes[$p] = null;
    if (!$changes) not_found();
    $res = commit_changes($repo, current_user(), 'Delete ' . $path, $changes);
    after_commit($repo, $res, 'Nothing to delete.');
}

function do_revert(): void {
    $repo = owner_repo($_POST['name'] ?? '');
    $full = repo_full($repo);
    try {
        $plan = revert_plan($repo, (string)($_POST['hash'] ?? ''));
        if ($plan['conflicts']) {
            flash('Can\'t revert automatically: ' . implode(', ', $plan['conflicts']) . ' changed again after that commit in the same lines. '
                . 'Use "Restore this version" in the file history, or "Roll back to here" in History.', 'err');
            redirect(url('commit', ['name' => $full, 'hash' => $_POST['hash'] ?? '']));
        }
        $res = commit_changes($repo, current_user(), revert_message($plan['commit']), $plan['changes']);
    } catch (ApiError $e) { flash($e->getMessage(), 'err'); redirect(url('history', ['name' => $full])); }
    after_commit($repo, $res, 'Nothing to revert: that commit is already undone.');
}

function do_rollback(): void {
    $repo = owner_repo($_POST['name'] ?? '');
    try {
        $plan = rollback_plan($repo, (string)($_POST['hash'] ?? ''));
        $res = commit_changes($repo, current_user(), 'Roll back to ' . substr($plan['commit']['hash'], 0, 8), $plan['changes']);
    } catch (ApiError $e) { flash($e->getMessage(), 'err'); redirect(url('history', ['name' => repo_full($repo)])); }
    after_commit($repo, $res, 'Already at that state, nothing to roll back.');
}

function do_restore(): void {
    $repo = owner_repo($_POST['name'] ?? '');
    try {
        $v = version_row($repo, (int)($_POST['vid'] ?? 0));
        if ($v['action'] === 'delete') throw new ApiError(400, 'that entry is a deletion');
        $res = commit_changes($repo, current_user(), 'Restore ' . $v['path'] . ' from ' . substr($v['commit_hash'], 0, 8), [$v['path'] => (string)file_content_at((int)$v['id'])]);
    } catch (ApiError $e) { flash($e->getMessage(), 'err'); redirect(url('history', ['name' => repo_full($repo)])); }
    after_commit($repo, $res, 'The file is already exactly that version.');
}

function serve_zip(): void {
    $repo = resolve_repo($_GET['name'] ?? '');
    if (!$repo || !can_view($repo, current_user())) not_found();
    if (!class_exists('ZipArchive')) { http_response_code(501); exit('ZIP download needs the PHP zip extension.'); }
    $at = null;
    if (($_GET['at'] ?? '') !== '') {
        $at = one('SELECT * FROM commits WHERE repo_id = ? AND hash = ?', [$repo['id'], (string)$_GET['at']]);
        if (!$at) not_found();
    }
    send_zip(build_zip($repo, $at), $repo['name'] . ($at ? '-' . substr($at['hash'], 0, 8) : ''));
}

function post_button(string $route, array $fields, string $label, string $cls = 'btn small', string $confirm = ''): string {
    $h = '<form method="post" action="?r=' . e($route) . '" class="inline"' . ($confirm !== '' ? ' onsubmit="return confirm(\'' . e(addslashes($confirm)) . '\')"' : '') . '>' . csrf_field();
    foreach ($fields as $k => $v) $h .= '<input type="hidden" name="' . e($k) . '" value="' . e((string)$v) . '">';
    return $h . '<button class="' . e($cls) . '" type="submit">' . e($label) . '</button></form>';
}

/* ---- duplicates & export with history ---- */

function dup_groups(int $repoId): array {          // sha => [paths] for identical non-empty files
    $g = [];
    foreach (all('SELECT path, sha FROM files WHERE repo_id = ? AND size > 0 AND sha IN
                  (SELECT sha FROM files WHERE repo_id = ? AND size > 0 GROUP BY sha HAVING COUNT(*) > 1) ORDER BY path', [$repoId, $repoId]) as $r)
        $g[$r['sha']][] = $r['path'];
    return $g;
}

function view_dups(): void {
    $repo = resolve_repo($_GET['name'] ?? '');
    if (!$repo || !can_view($repo, current_user())) not_found();
    $full = repo_full($repo);
    $owner = can_push($repo, current_user());
    page_head('Duplicates · ' . $full);
    breadcrumbs($repo['owner'], $repo['name'], '');
    $groups = dup_groups((int)$repo['id']);
    echo '<h1>Duplicate files</h1><p class="muted">Files with exactly the same content (same sha256). '
       . ($owner ? 'Delete the copies you don\'t need; it\'s a normal commit, so it can be reverted.' : '') . '</p>';
    if (!$groups) echo '<div class="panel muted">No duplicates in this repository.</div>';
    foreach ($groups as $sha => $paths) {
        $size = (int)val('SELECT size FROM files WHERE repo_id = ? AND sha = ? LIMIT 1', [$repo['id'], $sha]);
        echo '<div class="panel pad0"><div class="filehead">' . count($paths) . ' identical files &middot; ' . fmt_bytes($size)
           . ' &middot; sha256 <code>' . e(substr($sha, 0, 12)) . '&hellip;</code></div><table class="list"><tbody>';
        foreach ($paths as $p) {
            echo '<tr><td><a href="' . e(url('repo', ['name' => $full, 'path' => $p])) . '">' . e($p) . '</a></td><td class="acts">'
               . ($owner ? post_button('file_delete', ['name' => $full, 'path' => $p], 'Delete this copy', 'btn small danger', 'Delete ' . $p . '?') : '')
               . '</td></tr>';
        }
        echo '</tbody></table></div>';
    }
    page_foot();
}

/* One repository with its whole history as a single SQLite file (contents decrypted,
   readable with any SQLite tool). */
function serve_export(): void {
    ensure_memory();
    $repo = resolve_repo($_GET['name'] ?? '');
    if (!$repo || !can_view($repo, current_user())) not_found();
    $tmp = tempnam(sys_get_temp_dir(), 'cvx');
    @unlink($tmp);
    $x = new PDO('sqlite:' . $tmp);
    $x->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $x->exec("
      CREATE TABLE repo (name TEXT, owner TEXT, description TEXT, head_commit TEXT, exported_at INTEGER, format TEXT);
      CREATE TABLE commits (seq INTEGER PRIMARY KEY, hash TEXT UNIQUE, parent TEXT, author TEXT, message TEXT, created_at INTEGER);
      CREATE TABLE file_versions (id INTEGER PRIMARY KEY, commit_hash TEXT, path TEXT, action TEXT, content BLOB, diff TEXT, sha TEXT, size INTEGER, created_at INTEGER);
      CREATE TABLE files (path TEXT PRIMARY KEY, sha TEXT, size INTEGER, version_id INTEGER);
      CREATE INDEX fv_path ON file_versions(path, id);
      CREATE VIEW history AS SELECT c.seq, c.hash, c.author, datetime(c.created_at, 'unixepoch') AS time, c.message,
                                    v.path, v.action, v.size FROM commits c JOIN file_versions v ON v.commit_hash = c.hash ORDER BY c.seq, v.path;
    ");
    $x->beginTransaction();
    $x->prepare('INSERT INTO repo VALUES (?,?,?,?,?,?)')->execute([$repo['name'], $repo['owner'], $repo['description'], $repo['head_commit'], time(), 'codevault-export-1']);
    $ic = $x->prepare('INSERT INTO commits VALUES (?,?,?,?,?,?)');
    foreach (all('SELECT c.*, u.username FROM commits c LEFT JOIN users u ON u.id = c.user_id WHERE c.repo_id = ? ORDER BY c.id', [$repo['id']]) as $c)
        $ic->execute([$c['id'], $c['hash'], $c['parent'], $c['username'], $c['message'], $c['created_at']]);
    $iv = $x->prepare('INSERT INTO file_versions VALUES (?,?,?,?,?,?,?,?,?)');
    $st = q('SELECT * FROM file_versions WHERE repo_id = ? ORDER BY id', [$repo['id']]);
    while ($v = $st->fetch(PDO::FETCH_ASSOC)) {
        $iv->bindValue(1, (int)$v['id'], PDO::PARAM_INT);
        $iv->bindValue(2, $v['commit_hash']); $iv->bindValue(3, $v['path']); $iv->bindValue(4, $v['action']);
        $full = $v['action'] === 'delete' ? null : file_content_at((int)$v['id']);   // diffs are rebuilt: the export has every version in full
        $iv->bindValue(5, $full, $full === null ? PDO::PARAM_NULL : PDO::PARAM_LOB);
        $iv->bindValue(6, $v['diff'] === null ? null : dec_data($v['diff']));
        $iv->bindValue(7, $v['sha']); $iv->bindValue(8, $v['size']); $iv->bindValue(9, (int)$v['created_at'], PDO::PARAM_INT);
        $iv->execute();
    }
    $if = $x->prepare('INSERT INTO files VALUES (?,?,?,?)');
    foreach (all('SELECT path, sha, size, version_id FROM files WHERE repo_id = ? ORDER BY path', [$repo['id']]) as $f)
        $if->execute([$f['path'], $f['sha'], $f['size'], $f['version_id']]);
    $x->commit();
    $x = null;
    header('Content-Type: application/vnd.sqlite3');
    header('Content-Disposition: attachment; filename="' . preg_replace('/[^A-Za-z0-9._-]/', '_', $repo['owner'] . '-' . $repo['name']) . '-history.sqlite"');
    header('Content-Length: ' . filesize($tmp));
    readfile($tmp);
    @unlink($tmp);
    exit;
}

/* ---- collaborators (shared access) ---- */

function view_members(): void {
    $repo = resolve_repo($_GET['name'] ?? '');
    $u = current_user();
    if (!$repo || !can_manage($repo, $u)) not_found();
    $full = repo_full($repo);
    $rows = all('SELECT m.user_id, m.access, m.added_at, u.username, u.status FROM repo_members m JOIN users u ON u.id = m.user_id
                 WHERE m.repo_id = ? ORDER BY u.username COLLATE NOCASE', [$repo['id']]);
    page_head('Collaborators - ' . $full);
    breadcrumbs($repo['owner'], $repo['name'], '');
    echo '<h1>Collaborators</h1>'
       . '<div class="panel"><p><b>Read</b>: browse, search, download (ZIP / with history) and clone / pull with the client'
       . ($repo['is_private'] ? ' - also while the repository is private' : '') . '.<br>'
       . '<b>Read + write</b>: also push, upload, edit, apply patches, revert, roll back and restore. Their commits show their own name.<br>'
       . 'Only you' . ($u['role'] === 'admin' && (int)$u['id'] !== (int)$repo['owner_id'] ? ' (admin) and the owner' : ' (and admins)')
       . ' can change collaborators, make the repository public / private, or delete it.</p></div>';
    echo '<div class="panel pad0"><table class="list"><tr><th>User</th><th>Access</th><th>Added</th><th></th></tr>';
    if (!$rows) echo '<tr><td colspan="4" class="muted">Nobody yet - add someone below.</td></tr>';
    foreach ($rows as $m) {
        echo '<tr><td>' . e($m['username']) . ($m['status'] !== 'active' ? ' <span class="badge">disabled</span>' : '') . '</td><td>'
           . '<form method="post" action="?r=members" class="inline">' . csrf_field()
           . '<input type="hidden" name="name" value="' . e($full) . '"><input type="hidden" name="act" value="set">'
           . '<input type="hidden" name="user_id" value="' . (int)$m['user_id'] . '">'
           . '<select name="access" onchange="this.form.submit()">'
           . '<option value="read"' . ($m['access'] === 'read' ? ' selected' : '') . '>Read</option>'
           . '<option value="write"' . ($m['access'] === 'write' ? ' selected' : '') . '>Read + write</option></select>'
           . '<noscript><button class="btn small" type="submit">Save</button></noscript></form></td>'
           . '<td>' . timeago((int)$m['added_at']) . '</td><td class="acts">'
           . post_button('members', ['name' => $full, 'act' => 'remove', 'user_id' => $m['user_id']], 'Remove', 'btn small danger', 'Remove ' . $m['username'] . ' from ' . $full . '?')
           . '</td></tr>';
    }
    echo '</table></div>'
       . '<div class="panel"><h2 class="sub">Add a collaborator</h2><form method="post" action="?r=members">' . csrf_field()
       . '<input type="hidden" name="name" value="' . e($full) . '"><input type="hidden" name="act" value="add">'
       . '<label>Username <input type="text" name="username" required maxlength="64" autocomplete="off"></label>'
       . '<label>Access <select name="access"><option value="read">Read</option><option value="write">Read + write</option></select></label>'
       . '<button class="btn" type="submit">Add</button></form></div>';
    page_foot();
}

function do_members(): void {
    $repo = resolve_repo($_POST['name'] ?? '');
    $u = current_user();
    if (!$repo) redirect(url('home'));
    $full = repo_full($repo);
    $act = (string)($_POST['act'] ?? '');
    if ($act === 'leave') {                                  // a collaborator removing themselves
        q('DELETE FROM repo_members WHERE repo_id = ? AND user_id = ?', [$repo['id'], $u['id']]);
        flash('You left ' . $full . '.');
        redirect(url('home'));
    }
    if (!can_manage($repo, $u)) not_found();
    $access = ($_POST['access'] ?? '') === 'write' ? 'write' : 'read';
    $label = $access === 'write' ? 'read + write' : 'read';
    if ($act === 'add') {
        $who = one('SELECT * FROM users WHERE username = ?', [trim((string)($_POST['username'] ?? ''))]);
        if (!$who) flash('There is no user with that name.', 'err');
        elseif ((int)$who['id'] === (int)$repo['owner_id']) flash($who['username'] . ' owns this repository already.', 'err');
        else {
            q('INSERT OR REPLACE INTO repo_members (repo_id, user_id, access, added_at) VALUES (?, ?, ?, ?)', [$repo['id'], $who['id'], $access, time()]);
            flash($who['username'] . ' can now ' . ($access === 'write' ? 'read and write' : 'read') . ' ' . $full . '.');
        }
    } elseif ($act === 'set') {
        q('UPDATE repo_members SET access = ? WHERE repo_id = ? AND user_id = ?', [$access, $repo['id'], (int)($_POST['user_id'] ?? 0)]);
        flash('Access changed to ' . $label . '.');
    } elseif ($act === 'remove') {
        q('DELETE FROM repo_members WHERE repo_id = ? AND user_id = ?', [$repo['id'], (int)($_POST['user_id'] ?? 0)]);
        flash('Collaborator removed.');
    }
    redirect(url('members', ['name' => $full]));
}

/* ---- admin ---- */

function admin_tabs(string $cur): void {
    echo '<div class="tabs">'
       . '<a class="tab' . ($cur === 'overview' ? ' active' : '') . '" href="?r=admin">Overview</a>'
       . '<a class="tab' . ($cur === 'users' ? ' active' : '') . '" href="?r=admin_users">Users</a>'
       . '<a class="tab' . ($cur === 'repos' ? ' active' : '') . '" href="?r=admin_repos">Repositories</a>'
       . '<a class="tab' . ($cur === 'compact' ? ' active' : '') . '" href="?r=admin_compact">Compact</a></div>';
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
       . '<div class="stat"><div class="n">' . (int)val('SELECT COUNT(*) FROM file_versions WHERE base_id IS NOT NULL') . ' / ' . (int)val('SELECT COUNT(*) FROM file_versions WHERE action != \'delete\'')
       . '</div><div>versions stored as diffs</div></div>'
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

ensure_memory();
if (PHP_SAPI === 'cli' && ($argv[1] ?? '') === 'compact') {
    @set_time_limit(0);
    $st = compact_start();
    echo "Compacting " . $st['total_paths'] . " files...\n";
    do { $st = compact_batch(20); echo '  ' . $st['paths'] . ' / ' . $st['total_paths'] . ' files, ' . $st['diffs'] . " versions now stored as diffs\n"; } while (!$st['done']);
    foreach ($st['errors'] as $er) echo "  ! $er\n";
    echo 'File data: ' . fmt_bytes((int)$st['bytes_before']) . ' -> ' . fmt_bytes((int)$st['bytes_after']) . "\n";
    if (in_array('--vacuum', $argv, true)) { [$b, $a] = compact_vacuum(); echo 'VACUUM: database file ' . fmt_bytes($b) . ' -> ' . fmt_bytes($a) . "\n"; }
    else echo "Run with --vacuum to give the freed space back to the disk.\n";
    exit(0);
}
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
if (is_post() && !$_POST && !$_FILES && (int)($_SERVER['CONTENT_LENGTH'] ?? 0) > 0) {   // over php.ini post_max_size
    flash('That upload is bigger than the server allows (post_max_size ' . ini_get('post_max_size') . '). Upload fewer files at a time, or raise post_max_size and upload_max_filesize in php.ini.', 'err');
    redirect(url('home'));
}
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
    case 'members':     require_login(); post_or_view('do_members', 'view_members'); break;
    case 'history':     view_history(); break;
    case 'commit':      view_commit(); break;
    case 'search':      view_search(); break;
    case 'raw':         serve_raw(); break;
    case 'zip':         serve_zip(); break;
    case 'export':      serve_export(); break;
    case 'dups':        view_dups(); break;
    case 'upload':      require_login(); post_or_view('do_upload', 'view_upload'); break;
    case 'patch':       require_login(); if (is_post()) do_patch(); else view_patch(); break;
    case 'edit':        require_login(); post_or_view('do_edit', 'view_edit'); break;
    case 'file_delete': require_login(); if (is_post()) do_file_delete(); else redirect(url('home')); break;
    case 'move':        require_login(); post_or_view('do_move', 'view_move'); break;
    case 'revert':      require_login(); if (is_post()) do_revert(); else redirect(url('home')); break;
    case 'rollback':    require_login(); if (is_post()) do_rollback(); else redirect(url('home')); break;
    case 'restore':     require_login(); if (is_post()) do_restore(); else redirect(url('home')); break;
    case 'settings':    require_login(); post_or_view('do_settings', 'view_settings'); break;
    case 'admin':       require_admin(); view_admin(); break;
    case 'admin_users': require_admin(); view_admin_users(); break;
    case 'admin_repos': require_admin(); view_admin_repos(); break;
    case 'admin_save':  require_admin(); if (is_post()) do_admin_save(); else redirect(url('admin')); break;
    case 'admin_compact': require_admin(); post_or_view('do_admin_compact', 'view_admin_compact'); break;
    default:            view_home(); break;
}