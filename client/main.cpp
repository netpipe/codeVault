/* ============================================================================
   VaultSync - single-file Qt 5.12 desktop client for the CodeVault server
   ----------------------------------------------------------------------------
   Features
     - clone / pull   : fetches server-generated unified diffs and patches
                        local files (falls back to the full file). Files you
                        edited locally are MERGED with the server's changes;
                        if the same lines changed on both sides the file is
                        marked CONFLICT (server copy kept in .vault/conflicts)
                        and is never overwritten silently.
     - push           : diffs local files against cached server copies and
                        sends a diff bundle (binary/non-UTF8 = full file;
                        big files are uploaded on their own first, up to
                        the server's limit, 50 MB by default). Tick which files to push. Refuses when the
                        server has commits you haven't pulled yet.
     - changes tab    : synced / modified / new / deleted / conflict per
                        file, coloured diff of the selected file, revert
                        local changes (old versions go to .vault/trash).
     - history tab    : commits (or one file's versions) with their diffs;
                        browse a commit's files on the web or save them
                        as a .zip;
                        revert a commit, roll the repo back, restore a file
                        version - all done on the server as a new commit,
                        then pulled.
     - apply patch    : a .diff/.patch file (diff -u, git diff ...) applied
                        to your folder, or straight to the server.
     - repos          : list from the server, create a new one.
     - duplicates     : a new file with the content of a deleted one shows
                        as "moved from ..."; identical new files are named.
     - settings       : server URL, username, API key, repo, local folder
                        (each repository remembers its own local folder)
     - shared repos   : the list shows yours, the ones shared with you and
                        other people's public ones; read-only ones can be
                        pulled, and Push / Revert / Roll back are disabled
                        (QSettings); sync state lives in <folder>/.vault/
                        (state.json + cache/ + conflicts/ + trash/)

   Build:  qmake cv.pro && make        (Qt 5.12+, modules widgets + network)
           or Linux direct:
           g++ -fPIC -std=c++14 main.cpp -o vaultsync \
               $(pkg-config --cflags --libs Qt5Widgets Qt5Network)

   Server conventions implemented here (must not drift from index.php):
     - sha = sha256 hex of raw bytes
     - diff lines = content.split('\n'), KEEP trailing empty element
   ========================================================================== */

#include <QApplication>
#include <QBrush>
#include <QByteArray>
#include <QCheckBox>
#include <QCloseEvent>
#include <QColor>
#include <QComboBox>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDesktopServices>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFontDatabase>
#include <QFormLayout>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHash>
#include <QHeaderView>
#include <QInputDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMainWindow>
#include <QMenu>
#include <QMessageBox>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPalette>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QRegularExpression>
#include <QRegularExpressionValidator>
#include <QSet>
#include <QSettings>
#include <QSplitter>
#include <QStatusBar>
#include <QTabWidget>
#include <QTextBrowser>
#include <QTimer>
#include <QTreeWidget>
#include <QUrl>
#include <QUrlQuery>
#include <QVBoxLayout>
#include <QVector>
#include <algorithm>
#include <functional>

static const qint64 DEFAULT_MAX_FILE = 4 * 1024 * 1024;   // until the server tells us its limit
static const qint64 DEFAULT_INLINE   = 2 * 1024 * 1024;   // bigger files go up / down on their own

/* ============================ helpers ==================================== */

static QByteArray sha256hex(const QByteArray &d)
{ return QCryptographicHash::hash(d, QCryptographicHash::Sha256).toHex(); }

static QString shaStr(const QByteArray &d) { return QString::fromLatin1(sha256hex(d)); }

static bool looksBinary(const QByteArray &d)
{
    const int n = qMin(d.size(), 8192);
    for (int i = 0; i < n; ++i) if (d.at(i) == '\0') return true;
    return false;
}

/* ===================== unified diff engine ================================
   Mirrors index.php exactly: LCS line diff, 3-line context hunks,
   "@@ -os,oc +ns,nc @@" headers, tolerant parser, bottom-up patching.
=========================================================================== */

struct DiffOp { char type; QByteArray line; };   // ' ' context, '-' remove, '+' add

struct Hunk {
    int oldStart = 0, oldCount = 0, newStart = 0, newCount = 0;
    int oc = 0, nc = 0;                            // lines read so far (patch parser)
    bool oldNoNl = false, newNoNl = false;         // "\ No newline at end of file"
    QVector<DiffOp> lines;
};

static QList<QByteArray> diffSplit(const QByteArray &c)
{
    if (c.isEmpty()) return QList<QByteArray>();
    return c.split('\n');                          // keeps empty parts
}

static QByteArray joinLines(const QList<QByteArray> &lines)
{
    QByteArray out;
    for (int i = 0; i < lines.size(); ++i) { if (i) out += '\n'; out += lines[i]; }
    return out;
}

static QVector<DiffOp> diffOps(const QByteArray &oldC, const QByteArray &newC)
{
    const QList<QByteArray> a = diffSplit(oldC), b = diffSplit(newC);
    const int na = a.size(), nb = b.size();
    // identical start / end are kept as context without the (quadratic) LCS
    int pre = 0;
    while (pre < na && pre < nb && a[pre] == b[pre]) ++pre;
    int suf = 0;
    while (suf < na - pre && suf < nb - pre && a[na - 1 - suf] == b[nb - 1 - suf]) ++suf;
    QVector<DiffOp> ops;
    auto push = [&ops](char t, const QByteArray &l) { DiffOp o; o.type = t; o.line = l; ops.append(o); };
    for (int i = 0; i < pre; ++i) push(' ', a[i]);
    const int n = na - pre - suf, m = nb - pre - suf;
    if (qint64(n) * m > 4000000) {                 // too big for LCS: naive replace
        for (int i = 0; i < n; ++i) push('-', a[pre + i]);
        for (int j = 0; j < m; ++j) push('+', b[pre + j]);
    } else {
        QVector<int> dp((n + 1) * (m + 1), 0);
        const int W = m + 1;
        for (int i = n - 1; i >= 0; --i)
            for (int j = m - 1; j >= 0; --j)
                dp[i * W + j] = (a[pre + i] == b[pre + j]) ? dp[(i + 1) * W + j + 1] + 1
                                                           : qMax(dp[(i + 1) * W + j], dp[i * W + j + 1]);
        int i = 0, j = 0;
        while (i < n && j < m) {
            if (a[pre + i] == b[pre + j])                       { push(' ', a[pre + i]); ++i; ++j; }
            else if (dp[(i + 1) * W + j] >= dp[i * W + j + 1]) { push('-', a[pre + i]); ++i; }
            else                                                { push('+', b[pre + j]); ++j; }
        }
        while (i < n) { push('-', a[pre + i]); ++i; }
        while (j < m) { push('+', b[pre + j]); ++j; }
    }
    for (int i = na - suf; i < na; ++i) push(' ', a[i]);
    return ops;
}

static QVector<Hunk> diffHunks(const QVector<DiffOp> &ops, int context = 3)
{
    QVector<Hunk> hunks;
    QVector<int> changed;
    for (int k = 0; k < ops.size(); ++k) if (ops[k].type != ' ') changed.append(k);
    if (changed.isEmpty()) return hunks;

    QVector<QPair<int, int> > groups;
    int s = changed[0], e2 = changed[0];
    for (int x = 1; x < changed.size(); ++x) {
        const int k = changed[x];
        if (k - e2 <= 2 * context) e2 = k;
        else { groups.append(qMakePair(s, e2)); s = e2 = k; }
    }
    groups.append(qMakePair(s, e2));

    for (int g = 0; g < groups.size(); ++g) {
        const int start = qMax(0, groups[g].first - context);
        const int end   = qMin(ops.size() - 1, groups[g].second + context);
        int oi = 0, ni = 0;
        for (int k = 0; k < start; ++k) {
            if (ops[k].type != '+') ++oi;
            if (ops[k].type != '-') ++ni;
        }
        Hunk h; int oc = 0, nc = 0;
        for (int k = start; k <= end; ++k) {
            h.lines.append(ops[k]);
            if (ops[k].type != '+') ++oc;
            if (ops[k].type != '-') ++nc;
        }
        h.oldStart = (oc == 0) ? oi : oi + 1;  h.oldCount = oc;
        h.newStart = (nc == 0) ? ni : ni + 1;  h.newCount = nc;
        hunks.append(h);
    }
    return hunks;
}

static QByteArray makeUnifiedDiff(const QByteArray &oldC, const QByteArray &newC, const QByteArray &path)
{
    if (oldC == newC) return QByteArray();
    QByteArray out = "--- a/" + path + "\n+++ b/" + path + "\n";
    const QVector<Hunk> hunks = diffHunks(diffOps(oldC, newC));
    for (int i = 0; i < hunks.size(); ++i) {
        const Hunk &h = hunks[i];
        out += "@@ -" + QByteArray::number(h.oldStart) + "," + QByteArray::number(h.oldCount)
             + " +"   + QByteArray::number(h.newStart) + "," + QByteArray::number(h.newCount) + " @@\n";
        for (int k = 0; k < h.lines.size(); ++k)
            out += QByteArray(1, h.lines[k].type) + h.lines[k].line + "\n";
    }
    return out;
}

static QVector<Hunk> parseUnifiedDiff(const QByteArray &text)
{
    QVector<Hunk> hunks;
    const QByteArray t = QByteArray(text).replace("\r\n", "\n");
    const QList<QByteArray> lines = t.split('\n');
    static const QRegularExpression hunkRe(QLatin1String("^@@ -(\\d+)(?:,(\\d+))? \\+(\\d+)(?:,(\\d+))? @@"));
    int cur = -1;
    for (int i = 0; i < lines.size(); ++i) {
        const QByteArray &line = lines[i];
        const QRegularExpressionMatch m = hunkRe.match(QString::fromLatin1(line));
        if (m.hasMatch()) {
            Hunk h;
            h.oldStart = m.captured(1).toInt();
            h.oldCount = m.captured(2).isEmpty() ? 1 : m.captured(2).toInt();
            h.newStart = m.captured(3).toInt();
            h.newCount = m.captured(4).isEmpty() ? 1 : m.captured(4).toInt();
            hunks.append(h);
            cur = hunks.size() - 1;
            continue;
        }
        if (cur < 0) continue;
        Hunk &h = hunks[cur];
        if (line.isEmpty()) {                       // stripped empty context line
            int oc = 0, nc = 0;
            for (int k = 0; k < h.lines.size(); ++k) {
                if (h.lines[k].type != '+') ++oc;
                if (h.lines[k].type != '-') ++nc;
            }
            if (oc < h.oldCount || nc < h.newCount) { DiffOp o; o.type = ' '; h.lines.append(o); }
            continue;
        }
        if (line.at(0) == '\\') continue;           // "\ No newline at end of file"
        if (line.at(0) == ' ' || line.at(0) == '+' || line.at(0) == '-') {
            DiffOp o; o.type = line.at(0); o.line = line.mid(1);
            h.lines.append(o);
        }
    }
    return hunks;
}

/* Applies hunks bottom-up. fuzz > 0 also looks up to that many lines away for
   the hunk's text (like `patch` when lines moved). loose ignores a trailing \r
   when comparing and gives added lines the file's line ending (crlf). */
static bool hunksApply(QList<QByteArray> &lines, QVector<Hunk> hunks, int fuzz, bool loose, bool crlf, QString *err)
{
    std::sort(hunks.begin(), hunks.end(), [](const Hunk &a, const Hunk &b) {
        const int pa = (a.oldCount == 0) ? a.oldStart : a.oldStart - 1;
        const int pb = (b.oldCount == 0) ? b.oldStart : b.oldStart - 1;
        return pb < pa;                             // bottom-up keeps indexes valid
    });
    auto chomp = [](QByteArray x) { if (x.endsWith('\r')) x.chop(1); return x; };
    int limit = lines.size();
    for (int i = 0; i < hunks.size(); ++i) {
        const Hunk &h = hunks[i];
        const int start = (h.oldCount == 0) ? h.oldStart : h.oldStart - 1;
        QList<QByteArray> old;
        for (int k = 0; k < h.lines.size(); ++k) if (h.lines[k].type != '+') old.append(h.lines[k].line);
        const int n = old.size();
        int found = -1;
        for (int d = 0; d <= fuzz && found < 0; ++d) {
            const int cands[2] = { start - d, start + d };
            for (int c = 0; c < (d == 0 ? 1 : 2) && found < 0; ++c) {
                const int p = cands[c];
                if (p < 0 || p + n > limit) continue;
                bool ok = true;
                for (int k = 0; k < n && ok; ++k) {
                    const QByteArray &x = lines[p + k], &y = old[k];
                    if (x != y && !(loose && chomp(x) == chomp(y))) ok = false;
                }
                if (ok) found = p;
            }
        }
        if (found < 0) {
            if (err) *err = QString("context mismatch at line %1").arg(start + 1);
            return false;
        }
        QList<QByteArray> seg; int k2 = 0;
        for (int k = 0; k < h.lines.size(); ++k) {
            const DiffOp &l = h.lines[k];
            if (l.type == ' ') { seg.append(lines[found + k2]); ++k2; }
            else if (l.type == '-') ++k2;
            else if (!loose) seg.append(l.line);
            else { QByteArray c = chomp(l.line); if (crlf) c += '\r'; seg.append(c); }
        }
        for (int k = 0; k < n; ++k) lines.removeAt(found);
        for (int k = 0; k < seg.size(); ++k) lines.insert(found + k, seg[k]);
        limit = found;
    }
    return true;
}

static bool applyUnifiedDiff(const QByteArray &original, const QVector<Hunk> &hunks, QByteArray *out, QString *err, int fuzz = 0)
{
    QList<QByteArray> lines = diffSplit(original);
    if (!hunksApply(lines, hunks, fuzz, false, false, err)) return false;
    *out = joinLines(lines);
    return true;
}

/* ================= standard patch files (diff -u, git diff ...) ===========
   Same rules as the server's "Apply patch" page.
=========================================================================== */

struct PatchFile {
    QString oldPath, newPath;                       // empty = /dev/null
    bool hasOld = true, hasNew = true;
    bool git = false, binary = false, minus = false;
    QVector<Hunk> hunks;
};

static QString patchPath(QByteArray p, bool *isNull)
{
    if (p.endsWith('\r')) p.chop(1);
    const int t = p.indexOf('\t');
    if (t >= 0) p = p.left(t);                      // "--- file<TAB>2024-01-01 ..."
    p = p.trimmed();
    if (p.size() >= 2 && p.startsWith('"') && p.endsWith('"')) p = p.mid(1, p.size() - 2);
    *isNull = p.isEmpty() || p == "/dev/null";
    return *isNull ? QString() : QString::fromUtf8(p);
}

static QVector<PatchFile> parsePatch(const QByteArray &text)
{
    const QList<QByteArray> L = text.split('\n');
    QVector<PatchFile> files;
    int f = -1, h = -1;
    static const QRegularExpression gitRe(QLatin1String("^diff --git \"?(a/.+?)\"? \"?(b/.+?)\"?$"));
    static const QRegularExpression hunkRe(QLatin1String("^@@ -(\\d+)(?:,(\\d+))? \\+(\\d+)(?:,(\\d+))? @@"));
    for (int i = 0; i < L.size(); ++i) {
        const QByteArray &line = L[i];
        if (f >= 0 && h >= 0) {
            Hunk &hk = files[f].hunks[h];
            if (hk.oc < hk.oldCount || hk.nc < hk.newCount) {
                const char t = line.isEmpty() ? ' ' : line.at(0);   // blank = stripped empty context line
                if (t == ' ' || t == '+' || t == '-') {
                    DiffOp o; o.type = t; o.line = line.isEmpty() ? QByteArray() : line.mid(1);
                    hk.lines.append(o);
                    if (t != '+') ++hk.oc;
                    if (t != '-') ++hk.nc;
                    continue;
                }
            }
            if (!line.isEmpty() && line.at(0) == '\\') {
                if (!hk.lines.isEmpty()) {
                    const char lt = hk.lines.last().type;
                    if (lt != '+') hk.oldNoNl = true;
                    if (lt != '-') hk.newNoNl = true;
                }
                continue;
            }
        }
        QByteArray l = line; if (l.endsWith('\r')) l.chop(1);
        if (l.startsWith("diff --git ")) {
            files.append(PatchFile()); f = files.size() - 1; h = -1; files[f].git = true;
            const QRegularExpressionMatch m = gitRe.match(QString::fromUtf8(l));
            if (m.hasMatch()) { files[f].oldPath = m.captured(1); files[f].newPath = m.captured(2); }
            continue;
        }
        if (f >= 0 && h < 0 && files[f].git) {
            if (l.startsWith("new file mode"))     { files[f].hasOld = false; continue; }
            if (l.startsWith("deleted file mode")) { files[f].hasNew = false; continue; }
            if (l.startsWith("rename from "))      { files[f].oldPath = "a/" + QString::fromUtf8(l.mid(12)); continue; }
            if (l.startsWith("rename to "))        { files[f].newPath = "b/" + QString::fromUtf8(l.mid(10)); continue; }
            if (l.startsWith("Binary files ") || l == "GIT binary patch") { files[f].binary = true; continue; }
        }
        if (l.startsWith("--- ") && i + 1 < L.size() && L[i + 1].startsWith("+++ ")) {
            if (f < 0 || h >= 0 || files[f].minus) { files.append(PatchFile()); f = files.size() - 1; h = -1; }
            bool on = false, nn = false;
            files[f].oldPath = patchPath(l.mid(4), &on);
            files[f].newPath = patchPath(L[i + 1].mid(4), &nn);
            files[f].hasOld = !on; files[f].hasNew = !nn;
            files[f].minus = true; ++i;
            continue;
        }
        if (f >= 0) {
            const QRegularExpressionMatch m = hunkRe.match(QString::fromLatin1(l));
            if (m.hasMatch()) {
                Hunk hk;
                hk.oldStart = m.captured(1).toInt();
                hk.oldCount = m.captured(2).isEmpty() ? 1 : m.captured(2).toInt();
                hk.newStart = m.captured(3).toInt();
                hk.newCount = m.captured(4).isEmpty() ? 1 : m.captured(4).toInt();
                files[f].hunks.append(hk);
                h = files[f].hunks.size() - 1;
            }
        }
    }
    return files;
}

/* applies a standard patch's hunks to file content (real newline rules) */
static bool applyStdPatch(const QByteArray &cur, const QVector<Hunk> &hunks, QByteArray *out, QString *err)
{
    QList<QByteArray> lines = cur.isEmpty() ? QList<QByteArray>() : cur.split('\n');
    const bool nl = cur.isEmpty() || cur.endsWith('\n');
    if (!cur.isEmpty() && nl) lines.removeLast();
    int cr = 0;
    for (int i = 0; i < lines.size(); ++i) if (lines[i].endsWith('\r')) ++cr;
    if (!hunksApply(lines, hunks, 60, true, !lines.isEmpty() && cr * 2 > lines.size(), err)) return false;
    bool newNl = nl, sawNew = false;
    for (int i = 0; i < hunks.size(); ++i) if (hunks[i].newNoNl) { newNl = false; sawNew = true; }
    if (!sawNew) for (int i = 0; i < hunks.size(); ++i) if (hunks[i].oldNoNl) newNl = true;
    *out = lines.isEmpty() ? QByteArray() : joinLines(lines) + (newNl ? "\n" : "");
    return true;
}

/* ============================== API ======================================= */

class Api : public QObject {
public:
    typedef std::function<void(bool ok, const QJsonDocument &doc, const QByteArray &raw)> JsonCb;
    typedef std::function<void(bool ok, const QByteArray &data, const QByteArray &sha)> FileCb;

    explicit Api(QObject *parent = 0) : QObject(parent), m_nam(new QNetworkAccessManager(this)) {}

    std::function<void(int)> onPendingChanged;     // number of requests in flight

    void configure(const QString &server, const QString &user, const QString &key)
    { m_server = server.trimmed(); m_user = user.trimmed(); m_key = key.trimmed(); }

    bool ready(QString *why) const {
        if (m_server.isEmpty() || m_user.isEmpty() || m_key.isEmpty()) {
            if (why) *why = QLatin1String("Server URL, username and API key are required (get the API key from the web UI: Account settings).");
            return false;
        }
        return true;
    }

    void getJson(const QVector<QPair<QString, QString> > &params, JsonCb cb) {
        QUrl u(m_server);
        QUrlQuery qq;
        for (int i = 0; i < params.size(); ++i) qq.addQueryItem(params[i].first, params[i].second);
        u.setQuery(qq);
        hookJson(track(m_nam->get(makeReq(u)), 60000), cb);
    }

    void postJson(const QString &action, const QJsonObject &body, JsonCb cb) {
        QUrl u(m_server);
        QUrlQuery qq; qq.addQueryItem(QLatin1String("a"), action); u.setQuery(qq);
        hookJson(track(m_nam->post(makeReq(u), QJsonDocument(body).toJson(QJsonDocument::Compact)), 300000), cb);
    }

    void getFile(const QString &repo, const QString &path, FileCb cb) {
        QUrl u(m_server);
        QUrlQuery qq;
        qq.addQueryItem(QLatin1String("a"), QLatin1String("file"));
        qq.addQueryItem(QLatin1String("repo"), repo);
        qq.addQueryItem(QLatin1String("path"), path);
        u.setQuery(qq);
        QNetworkReply *rep = track(m_nam->get(makeReq(u)), 1200000);
        connect(rep, &QNetworkReply::finished, this, [this, rep, cb]() {
            const bool ok = rep->error() == QNetworkReply::NoError;
            const QByteArray data = rep->readAll();
            const QByteArray sha = rep->rawHeader("X-File-SHA256");
            cb(ok, data, sha);
            rep->deleteLater();
            done();
        });
    }

    void postRaw(const QVector<QPair<QString, QString> > &params, const QByteArray &data, JsonCb cb) {   // one big file
        QUrl u(m_server);
        QUrlQuery qq;
        for (int i = 0; i < params.size(); ++i) qq.addQueryItem(params[i].first, params[i].second);
        u.setQuery(qq);
        QNetworkRequest r = makeReq(u);
        r.setHeader(QNetworkRequest::ContentTypeHeader, QLatin1String("application/octet-stream"));
        hookJson(track(m_nam->post(r, data), 1200000), cb);
    }

    void getRaw(const QVector<QPair<QString, QString> > &params, FileCb cb) {      // binary download (zip)
        QUrl u(m_server);
        QUrlQuery qq;
        for (int i = 0; i < params.size(); ++i) qq.addQueryItem(params[i].first, params[i].second);
        u.setQuery(qq);
        QNetworkReply *rep = track(m_nam->get(makeReq(u)), 300000);
        connect(rep, &QNetworkReply::finished, this, [this, rep, cb]() {
            const bool ok = rep->error() == QNetworkReply::NoError;
            cb(ok, rep->readAll(), QByteArray());
            rep->deleteLater();
            done();
        });
    }

    int pending() const { return m_pending; }

private:
    QNetworkRequest makeReq(const QUrl &u) {
        QNetworkRequest r(u);
        r.setRawHeader("X-User", m_user.toUtf8());
        r.setRawHeader("X-API-Key", m_key.toUtf8());
        r.setHeader(QNetworkRequest::ContentTypeHeader, QLatin1String("application/json"));
        r.setAttribute(QNetworkRequest::FollowRedirectsAttribute, true);
        return r;
    }
    QNetworkReply *track(QNetworkReply *rep, int timeoutMs) {
        ++m_pending;
        if (onPendingChanged) onPendingChanged(m_pending);
        QPointer<QNetworkReply> guard(rep);
        QTimer::singleShot(timeoutMs, this, [guard]() { if (guard && guard->isRunning()) guard->abort(); });
        return rep;
    }
    void done() { --m_pending; if (onPendingChanged) onPendingChanged(m_pending); }
    void hookJson(QNetworkReply *rep, JsonCb cb) {
        connect(rep, &QNetworkReply::finished, this, [this, rep, cb]() {
            const QByteArray data = rep->readAll();
            const bool ok = rep->error() == QNetworkReply::NoError;
            QJsonParseError pe;
            QJsonDocument doc = QJsonDocument::fromJson(data, &pe);
            if (pe.error != QJsonParseError::NoError) doc = QJsonDocument();
            if (!ok && doc.isNull() && rep->error() == QNetworkReply::OperationCanceledError)
                doc = QJsonDocument(QJsonObject{{QLatin1String("error"), QLatin1String("timed out")}});
            cb(ok, doc, data);
            rep->deleteLater();
            done();
        });
    }

    QNetworkAccessManager *m_nam;
    QString m_server, m_user, m_key;
    int m_pending = 0;
};

typedef QVector<QPair<QString, QString> > Params;
static Params P(std::initializer_list<QPair<QString, QString> > l) { return Params(l); }
static QPair<QString, QString> kv(const char *k, const QString &v) { return qMakePair(QString(QLatin1String(k)), v); }

/* =========================== MainWindow =================================== */

class MainWindow : public QMainWindow {
public:
    MainWindow() : m_api(new Api(this)) {
        setWindowTitle(QLatin1String("VaultSync - CodeVault client"));
        resize(1150, 780);

        QWidget *cw = new QWidget(this);
        setCentralWidget(cw);
        QVBoxLayout *v = new QVBoxLayout(cw);

        /* ---- connection ---- */
        QGroupBox *conn = new QGroupBox(QLatin1String("Connection"));
        QGridLayout *g = new QGridLayout(conn);
        m_server = new QLineEdit(); m_server->setPlaceholderText(QLatin1String("https://example.com/codevault/index.php"));
        m_user   = new QLineEdit();
        m_key    = new QLineEdit(); m_key->setEchoMode(QLineEdit::Password);
        m_repo   = new QComboBox(); m_repo->setEditable(true); m_repo->setMinimumContentsLength(22);
        m_repo->lineEdit()->setPlaceholderText(QLatin1String("username/reponame"));
        m_dir    = new QLineEdit();
        QPushButton *browse = new QPushButton(QLatin1String("Browse..."));
        QPushButton *open   = new QPushButton(QLatin1String("Open"));
        open->setToolTip(QLatin1String("Open the local folder"));
        QPushButton *save   = new QPushButton(QLatin1String("Save settings"));
        m_btnTest    = new QPushButton(QLatin1String("Test connection"));
        m_btnRepos   = new QPushButton(QLatin1String("Reload"));
        m_btnRepos->setToolTip(QLatin1String("Load my repositories from the server"));
        
        m_btnNewRepo = new QPushButton(QLatin1String("New..."));
        m_btnNewRepo->setToolTip(QLatin1String("Create a repository on the server"));
        g->addWidget(new QLabel(QLatin1String("Server URL")), 0, 0);
        g->addWidget(m_server, 0, 1);
        g->addWidget(new QLabel(QLatin1String("Username")), 0, 2);
        g->addWidget(m_user, 0, 3);
        g->addWidget(new QLabel(QLatin1String("API key")), 0, 4);
        g->addWidget(m_key, 0, 5);
        g->addWidget(m_btnTest, 0, 6);
        g->addWidget(new QLabel(QLatin1String("Repository")), 1, 0);
        QHBoxLayout *rh = new QHBoxLayout();
        m_accessLabel = new QLabel();
        rh->addWidget(m_repo, 1); rh->addWidget(m_accessLabel); rh->addWidget(m_btnRepos); rh->addWidget(m_btnNewRepo);
        g->addLayout(rh, 1, 1);
        g->addWidget(new QLabel(QLatin1String("Local folder")), 1, 2);
        QHBoxLayout *dh = new QHBoxLayout();
        dh->addWidget(m_dir, 1); dh->addWidget(browse); dh->addWidget(open);
        g->addLayout(dh, 1, 3, 1, 3);
        g->addWidget(save, 1, 6);
        g->setColumnStretch(1, 2); g->setColumnStretch(3, 2); g->setColumnStretch(5, 1);
        v->addWidget(conn);

        /* ---- actions ---- */
        QHBoxLayout *btns = new QHBoxLayout();
        m_btnScan   = new QPushButton(QLatin1String("Refresh"));
        m_btnScan->setToolTip(QLatin1String("Re-scan the local folder (F5)"));
        m_btnScan->setShortcut(QKeySequence(Qt::Key_F5));
        m_btnPull   = new QPushButton(QLatin1String("Pull / Clone"));
        m_btnPull->setToolTip(QLatin1String("Get the server's changes. Your own edits are kept and merged."));
        m_msg       = new QLineEdit(); m_msg->setPlaceholderText(QLatin1String("Commit message..."));
        m_btnPush   = new QPushButton(QLatin1String("Push ticked"));
        m_btnPush->setToolTip(QLatin1String("Send the ticked files to the server as one commit (Ctrl+Enter in the message box)"));
        m_btnRevert = new QPushButton(QLatin1String("Revert selected..."));
        m_btnRevert->setToolTip(QLatin1String("Undo your local changes in the selected files (your version goes to .vault/trash)"));
        m_btnPatch  = new QPushButton(QLatin1String("Apply patch..."));
        m_btnPatch->setToolTip(QLatin1String("Apply a .diff / .patch file to your folder or straight to the server"));
        btns->addWidget(m_btnScan);
        btns->addWidget(m_btnPull);
        btns->addWidget(m_msg, 1);
        btns->addWidget(m_btnPush);
        btns->addSpacing(12);
        btns->addWidget(m_btnRevert);
        btns->addWidget(m_btnPatch);
        v->addLayout(btns);

        /* ---- tabs ---- */
        m_tabs = new QTabWidget();
        QFont mono = QFontDatabase::systemFont(QFontDatabase::FixedFont);

        // Changes
        QWidget *chg = new QWidget();
        QVBoxLayout *cv = new QVBoxLayout(chg); cv->setContentsMargins(4, 4, 4, 4);
        QHBoxLayout *ch = new QHBoxLayout();
        m_hideSynced = new QCheckBox(QLatin1String("Only show changed files"));
        m_hideSynced->setChecked(true);
        m_summary = new QLabel();
        QPushButton *tickAll = new QPushButton(QLatin1String("Tick all"));
        QPushButton *tickNone = new QPushButton(QLatin1String("Untick all"));
        ch->addWidget(m_hideSynced); ch->addWidget(m_summary, 1); ch->addWidget(tickAll); ch->addWidget(tickNone);
        cv->addLayout(ch);
        m_splitChanges = new QSplitter(Qt::Horizontal);
        m_tree = new QTreeWidget();
        m_tree->setHeaderLabels(QStringList() << QLatin1String("Path") << QLatin1String("State") << QLatin1String("Size"));
        m_tree->setRootIsDecorated(false);
        m_tree->setSortingEnabled(true);
        m_tree->setSelectionMode(QAbstractItemView::ExtendedSelection);
        m_tree->setContextMenuPolicy(Qt::CustomContextMenu);
        m_tree->header()->setSectionResizeMode(0, QHeaderView::Stretch);
        m_tree->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
        m_tree->header()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
        QWidget *dw = new QWidget(); QVBoxLayout *dv = new QVBoxLayout(dw); dv->setContentsMargins(0, 0, 0, 0);
        m_diffTitle = new QLabel(QLatin1String("Select a file to see its changes."));
        m_diffTitle->setWordWrap(true);
        m_diff = new QTextBrowser(); m_diff->setFont(mono); m_diff->setLineWrapMode(QTextEdit::NoWrap);
        dv->addWidget(m_diffTitle); dv->addWidget(m_diff, 1);
        m_splitChanges->addWidget(m_tree); m_splitChanges->addWidget(dw);
        m_splitChanges->setStretchFactor(0, 2); m_splitChanges->setStretchFactor(1, 3);
        cv->addWidget(m_splitChanges, 1);
        m_tabs->addTab(chg, QLatin1String("Changes"));

        // History
        QWidget *his = new QWidget();
        QVBoxLayout *hv = new QVBoxLayout(his); hv->setContentsMargins(4, 4, 4, 4);
        QHBoxLayout *hh = new QHBoxLayout();
        m_histTitle = new QLabel(QLatin1String("Commits"));
        m_btnHistAll     = new QPushButton(QLatin1String("Show all commits"));
        m_btnHistRefresh = new QPushButton(QLatin1String("Refresh"));
        m_btnHistRevert  = new QPushButton(QLatin1String("Revert this commit"));
        m_btnHistRevert->setToolTip(QLatin1String("Undo the changes of the selected commit (new commit on the server, then pulled)"));
        m_btnRollback    = new QPushButton(QLatin1String("Roll back to here"));
        m_btnRollback->setToolTip(QLatin1String("Put every file back the way it was after the selected commit"));
        m_btnRestore     = new QPushButton(QLatin1String("Restore this version"));
        m_btnRestore->setToolTip(QLatin1String("Make the selected version of the file the current one"));
        hh->addWidget(m_histTitle, 1); hh->addWidget(m_btnHistAll); hh->addWidget(m_btnHistRefresh);
        m_btnHistWeb = new QPushButton(QLatin1String("Browse on web"));
        m_btnHistWeb->setToolTip(QLatin1String("Open the repository as it was at the selected commit in your browser"));
        m_btnHistZip = new QPushButton(QLatin1String("Save files at this commit..."));
        m_btnHistZip->setToolTip(QLatin1String("Download every file as it was at the selected commit, as a .zip"));
        hh->addWidget(m_btnHistWeb); hh->addWidget(m_btnHistZip);
        hh->addWidget(m_btnHistRevert); hh->addWidget(m_btnRollback); hh->addWidget(m_btnRestore);
        hv->addLayout(hh);
        m_splitHist = new QSplitter(Qt::Horizontal);
        m_hist = new QTreeWidget();
        m_hist->setRootIsDecorated(false);
        m_hist->setHeaderLabels(QStringList() << QLatin1String("Commit") << QLatin1String("Message") << QLatin1String("Author")
                                              << QLatin1String("When") << QLatin1String("Files"));
        m_hist->header()->setSectionResizeMode(1, QHeaderView::Stretch);
        m_histDiff = new QTextBrowser(); m_histDiff->setFont(mono); m_histDiff->setLineWrapMode(QTextEdit::NoWrap);
        m_splitHist->addWidget(m_hist); m_splitHist->addWidget(m_histDiff);
        m_splitHist->setStretchFactor(0, 2); m_splitHist->setStretchFactor(1, 3);
        hv->addWidget(m_splitHist, 1);
        m_tabs->addTab(his, QLatin1String("History"));

        m_log = new QPlainTextEdit();
        m_log->setReadOnly(true);
        m_log->setMaximumBlockCount(2000);
        m_splitMain = new QSplitter(Qt::Vertical);
        m_splitMain->addWidget(m_tabs); m_splitMain->addWidget(m_log);
        m_splitMain->setStretchFactor(0, 4); m_splitMain->setStretchFactor(1, 1);
        v->addWidget(m_splitMain, 1);

        m_busyLabel = new QLabel();
        statusBar()->addPermanentWidget(m_busyLabel);

        m_actionWidgets << m_btnTest << m_btnRepos << m_btnNewRepo << m_btnPull << m_btnPush << m_btnRevert << m_btnPatch
                        << m_btnHistRefresh << m_btnHistRevert << m_btnRollback << m_btnRestore << m_btnHistAll << m_btnHistWeb << m_btnHistZip;

        /* ---- wiring ---- */
        connect(browse, &QPushButton::clicked, this, [this]() {
            const QString d = QFileDialog::getExistingDirectory(this, QLatin1String("Choose project folder"), m_dir->text());
            if (!d.isEmpty()) { m_dir->setText(d); doScan(true); }
        });
        connect(open, &QPushButton::clicked, this, [this]() {
            if (!dir().isEmpty()) QDesktopServices::openUrl(QUrl::fromLocalFile(dir()));
        });
        connect(save,    &QPushButton::clicked, this, [this]() { saveSettings(); log(QLatin1String("Settings saved.")); });
        connect(m_btnTest, &QPushButton::clicked, this, [this]() { doTest(); });
        connect(m_btnRepos, &QPushButton::clicked, this, [this]() { loadRepos(true); });
        connect(m_btnNewRepo, &QPushButton::clicked, this, [this]() { doNewRepo(); });
        connect(m_btnScan, &QPushButton::clicked, this, [this]() { doScan(false); });
        connect(m_btnPull, &QPushButton::clicked, this, [this]() { doPull(); });
        connect(m_btnPush, &QPushButton::clicked, this, [this]() { doPush(); });
        connect(m_msg, &QLineEdit::returnPressed, this, [this]() {
            if (QApplication::keyboardModifiers() & Qt::ControlModifier) doPush();
        });
        connect(m_btnRevert, &QPushButton::clicked, this, [this]() { doRevertLocal(selectedPaths()); });
        connect(m_btnPatch, &QPushButton::clicked, this, [this]() { doApplyPatch(QString()); });
        connect(m_hideSynced, &QCheckBox::toggled, this, [this]() { doScan(true); });
        connect(tickAll, &QPushButton::clicked, this, [this]() { setAllTicks(true); });
        connect(tickNone, &QPushButton::clicked, this, [this]() { setAllTicks(false); });
        connect(m_tree, &QTreeWidget::itemSelectionChanged, this, [this]() {
            const QStringList s = selectedPaths();
            if (s.size() == 1) showFileDiff(s.first());
        });
        connect(m_tree, &QTreeWidget::itemChanged, this, [this](QTreeWidgetItem *it, int col) {
            if (col != 0 || m_filling) return;
            if (it->checkState(0) == Qt::Checked) m_unticked.remove(it->text(0)); else m_unticked.insert(it->text(0));
            updateSummary();
        });
        connect(m_tree, &QTreeWidget::customContextMenuRequested, this, [this](const QPoint &pt) { treeMenu(pt); });
        connect(m_repo, &QComboBox::currentTextChanged, this, [this]() {
            m_hist->clear(); m_histDiff->clear(); m_histLoadedFor.clear();
            applyAccess();
            // each repository remembers its own local folder: switch to it
            const QString d = QSettings(QLatin1String("CodeVault"), QLatin1String("VaultSync"))
                                  .value(QLatin1String("repoDirs")).toMap().value(repo()).toString();
            if (!d.isEmpty() && d != m_dir->text()) {
                m_dir->setText(d);
                log(QLatin1String("Local folder for ") + repo() + QLatin1String(": ") + d);
                doScan(true);
            }
        });
        connect(m_tabs, &QTabWidget::currentChanged, this, [this](int i) {
            if (i == 1 && m_histLoadedFor != histKey()) loadHistory();
        });
        connect(m_hist, &QTreeWidget::itemSelectionChanged, this, [this]() { histSelected(); });
        connect(m_btnHistRefresh, &QPushButton::clicked, this, [this]() { loadHistory(); });
        connect(m_btnHistAll, &QPushButton::clicked, this, [this]() { m_histPath.clear(); loadHistory(); });
        connect(m_btnHistRevert, &QPushButton::clicked, this, [this]() { serverAction(QLatin1String("revert")); });
        connect(m_btnRollback, &QPushButton::clicked, this, [this]() { serverAction(QLatin1String("rollback")); });
        connect(m_btnRestore, &QPushButton::clicked, this, [this]() { serverAction(QLatin1String("restore")); });
        connect(m_btnHistWeb, &QPushButton::clicked, this, [this]() { openCommitOnWeb(); });
        connect(m_btnHistZip, &QPushButton::clicked, this, [this]() { saveCommitZip(QString()); });

        m_api->onPendingChanged = [this](int n) { setBusy(n > 0); };

        QSettings s(QLatin1String("CodeVault"), QLatin1String("VaultSync"));
        m_server->setText(s.value(QLatin1String("server")).toString());
        m_user->setText(s.value(QLatin1String("user")).toString());
        m_key->setText(s.value(QLatin1String("key")).toString());
        const QStringList knownRepos = s.value(QLatin1String("repos")).toStringList();
        const QVariantMap acc = s.value(QLatin1String("repoAccess")).toMap();
        for (QVariantMap::const_iterator it = acc.begin(); it != acc.end(); ++it) m_repoAccess.insert(it.key(), it.value().toString());
        m_repo->addItems(knownRepos);
        m_repo->setEditText(s.value(QLatin1String("repo")).toString());
        m_dir->setText(s.value(QLatin1String("dir")).toString());
        m_maxFile = s.value(QLatin1String("maxFile"), DEFAULT_MAX_FILE).toLongLong();
        m_inline  = s.value(QLatin1String("inlineMax"), DEFAULT_INLINE).toLongLong();
        restoreGeometry(s.value(QLatin1String("geometry")).toByteArray());
        m_splitMain->restoreState(s.value(QLatin1String("splitMain")).toByteArray());
        m_splitChanges->restoreState(s.value(QLatin1String("splitChanges")).toByteArray());
        m_splitHist->restoreState(s.value(QLatin1String("splitHist")).toByteArray());
        setBusy(false);

        log(QLatin1String("VaultSync ready. Fill the connection -> Test connection -> pick/create a repository -> Pull / Clone or Push."));
        if (!dir().isEmpty() && QDir(dir()).exists()) doScan(true);
    }

protected:
    void closeEvent(QCloseEvent *e) override {
        QSettings s(QLatin1String("CodeVault"), QLatin1String("VaultSync"));
        s.setValue(QLatin1String("geometry"), saveGeometry());
        s.setValue(QLatin1String("splitMain"), m_splitMain->saveState());
        s.setValue(QLatin1String("splitChanges"), m_splitChanges->saveState());
        s.setValue(QLatin1String("splitHist"), m_splitHist->saveState());
        QMainWindow::closeEvent(e);
    }
    bool event(QEvent *e) override {
        // coming back to the window (after editing files elsewhere): refresh the list
        if (e->type() == QEvent::WindowActivate && m_api->pending() == 0 && m_lastScan.isValid()
            && m_lastScan.msecsTo(QDateTime::currentDateTime()) > 2000 && !dir().isEmpty() && QDir(dir()).exists())
            QTimer::singleShot(0, this, [this]() { doScan(true); });
        return QMainWindow::event(e);
    }

private:
    struct Item {
        QString path, action, from;          // from: the old path of a 'move'
        QByteArray content, oldContent;
        QString oldSha, newSha;
        bool needFetch = false;
        bool haveOld   = false;
        bool forceFull = false;
        bool blob      = false;                         // sent with ?a=blob before the push
    };

    struct PullRun {                                  // state of one pull while it runs
        QJsonArray changes;
        QString oldBase, head;
        bool snapshot = false;
        QJsonObject oldFiles, files;
        QSet<QString> conflicts, newConflicts;
        int applied = 0, merged = 0, problems = 0;
        bool retry = false;
        std::function<void()> then;
    };

    /* ---------- small helpers ---------- */

    void log(const QString &s)
    { m_log->appendPlainText(QLatin1String("[") + QDateTime::currentDateTime().toString(QLatin1String("HH:mm:ss")) + QLatin1String("] ") + s); }

    QString errText(const QJsonDocument &doc, const QByteArray &raw) const {
        QString msg;
        if (!doc.isNull() && doc.object().contains(QLatin1String("error")))
            msg = doc.object().value(QLatin1String("error")).toString();
        else msg = QString::fromUtf8(raw.left(300));
        if (msg.isEmpty()) msg = QLatin1String("request failed (network/SSL?)");
        return msg;
    }

    void logErr(const QJsonDocument &doc, const QByteArray &raw) {
        const QString msg = errText(doc, raw);
        log(QLatin1String("ERROR: ") + msg);
        if (msg.contains(QLatin1String("mismatch")) || msg.contains(QLatin1String("re-pull")))
            log(QLatin1String("Tip: click Pull / Clone first, then push again."));
    }

    void setBusy(bool busy) {
        for (int i = 0; i < m_actionWidgets.size(); ++i) m_actionWidgets[i]->setEnabled(!busy);
        m_busyLabel->setText(busy ? QLatin1String("Working...") : QString());
        if (!busy) applyAccess();
        QApplication::restoreOverrideCursor();
        if (busy) QApplication::setOverrideCursor(Qt::BusyCursor);
    }

    QString dir()  const { return QDir::fromNativeSeparators(m_dir->text().trimmed()); }
    QString repo() const { return m_repo->currentText().trimmed(); }
    QString vaultDir()   const { return dir() + QLatin1String("/.vault"); }
    QString statePath()  const { return vaultDir() + QLatin1String("/state.json"); }
    QString cacheFile(const QString &rel) const { return vaultDir() + QLatin1String("/cache/") + rel; }
    QString conflictFile(const QString &rel) const { return vaultDir() + QLatin1String("/conflicts/") + rel; }
    QString localFile(const QString &rel) const { return dir() + QLatin1Char('/') + rel; }

    void configureApi() { m_api->configure(m_server->text(), m_user->text(), m_key->text()); }

    void readLimits(const QJsonObject &o) {
        const QJsonObject l = o.value(QLatin1String("limits")).toObject();
        if (l.isEmpty()) return;
        const qint64 mf = l.value(QLatin1String("max_file_bytes")).toVariant().toLongLong();
        const qint64 in = l.value(QLatin1String("inline_max_bytes")).toVariant().toLongLong();
        if (mf > 0 && mf != m_maxFile) {
            m_maxFile = mf;
            log(QString(QLatin1String("Server file size limit: %1 MB.")).arg(mf / (1024 * 1024)));
        }
        if (in > 0) m_inline = in;
        QSettings s(QLatin1String("CodeVault"), QLatin1String("VaultSync"));
        s.setValue(QLatin1String("maxFile"), m_maxFile);
        s.setValue(QLatin1String("inlineMax"), m_inline);
    }

    bool ensureDir() {
        if (dir().isEmpty()) { log(QLatin1String("Set a local folder first.")); return false; }
        if (!QDir().mkpath(dir())) { log(QLatin1String("Cannot create folder: ") + dir()); return false; }
        return true;
    }

    bool requireRepo() {
        if (repo().isEmpty() || !repo().contains(QLatin1Char('/'))) {
            log(QLatin1String("Set the repository as username/reponame."));
            return false;
        }
        return true;
    }

    // a folder is linked to one repository (state.json remembers which)
    bool folderMatchesRepo() {
        const QString linked = loadState().value(QLatin1String("repo")).toString();
        if (!linked.isEmpty() && linked.compare(repo(), Qt::CaseInsensitive) != 0) {
            QMessageBox::warning(this, QLatin1String("Different repository"),
                QString(QLatin1String("The folder %1 is linked to %2.\n\nPick another (empty) folder for %3, or switch the repository back to %2."))
                    .arg(dir(), linked, repo()));
            return false;
        }
        return true;
    }

    bool ready() {
        configureApi();
        QString why;
        if (!m_api->ready(&why)) { log(why); return false; }
        return requireRepo() && ensureDir() && folderMatchesRepo();
    }

    static bool readFile(const QString &p, QByteArray *out) {
        QFile f(p);
        if (!f.open(QIODevice::ReadOnly)) return false;
        *out = f.readAll();
        return true;
    }

    static bool writeFile(const QString &p, const QByteArray &data) {
        const QFileInfo fi(p);
        QDir().mkpath(fi.absolutePath());
        QFile f(p);
        if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) return false;
        return f.write(data) == data.size();
    }

    QJsonObject loadState() {
        QByteArray d;
        if (dir().isEmpty() || !readFile(statePath(), &d)) return QJsonObject();
        const QJsonDocument doc = QJsonDocument::fromJson(d);
        return doc.isObject() ? doc.object() : QJsonObject();
    }

    QSet<QString> stateConflicts(const QJsonObject &st) {
        QSet<QString> c;
        const QJsonArray a = st.value(QLatin1String("conflicts")).toArray();
        for (int i = 0; i < a.size(); ++i) if (QFileInfo(conflictFile(a[i].toString())).isFile()) c.insert(a[i].toString());
        return c;
    }

    // repository -> local folder, kept in the settings (one map, as repo names contain '/')
    void rememberRepoDir() {
        if (repo().isEmpty() || !repo().contains(QLatin1Char('/')) || m_dir->text().trimmed().isEmpty()) return;
        QSettings s(QLatin1String("CodeVault"), QLatin1String("VaultSync"));
        QVariantMap m = s.value(QLatin1String("repoDirs")).toMap();
        m.insert(repo(), m_dir->text().trimmed());
        s.setValue(QLatin1String("repoDirs"), m);
    }

    void saveState(const QString &base, const QJsonObject &files, const QSet<QString> &conflicts) {
        rememberRepoDir();                              // a pull / push links this folder to the repository
        QJsonObject o;
        o[QLatin1String("base")]  = base;
        o[QLatin1String("repo")]  = repo();
        o[QLatin1String("files")] = files;
        QStringList cl = conflicts.values(); cl.sort();
        o[QLatin1String("conflicts")] = QJsonArray::fromStringList(cl);
        QDir().mkpath(vaultDir());
        writeFile(statePath(), QJsonDocument(o).toJson(QJsonDocument::Indented));
    }

    // moves a local file into .vault/trash/<time>/ so a revert can be undone by hand
    QString trashDir() {
        if (m_trashStamp.isEmpty()) m_trashStamp = QDateTime::currentDateTime().toString(QLatin1String("yyyyMMdd-HHmmss"));
        return vaultDir() + QLatin1String("/trash/") + m_trashStamp;
    }
    void toTrash(const QString &rel) {
        QByteArray d;
        if (readFile(localFile(rel), &d)) writeFile(trashDir() + QLatin1Char('/') + rel, d);
    }

    void walkRec(const QString &root, const QString &rel, QHash<QString, QByteArray> *files, QStringList *skipped) {
        QDir d(rel.isEmpty() ? root : root + QLatin1Char('/') + rel);
        const QFileInfoList ents = d.entryInfoList(QDir::Files | QDir::Dirs | QDir::NoDotAndDotDot | QDir::Hidden, QDir::Name);
        for (int i = 0; i < ents.size(); ++i) {
            const QFileInfo &fi = ents[i];
            const QString rp = rel.isEmpty() ? fi.fileName() : rel + QLatin1Char('/') + fi.fileName();
            if (fi.isDir()) {
                if (fi.fileName() == QLatin1String(".vault") || fi.fileName() == QLatin1String(".git")) continue;
                if (fi.isSymLink()) continue;
                walkRec(root, rp, files, skipped);
            } else {
                if (fi.size() > m_maxFile) { if (skipped) skipped->append(rp); continue; }
                QByteArray c;
                if (readFile(fi.absoluteFilePath(), &c)) files->insert(rp, c);
            }
        }
    }

    void walkLocal(QHash<QString, QByteArray> *files, QStringList *skipped = 0) { walkRec(dir(), QString(), files, skipped); }

    bool verifySha(const QByteArray &data, const QJsonObject &c, const QString &path) {
        if (c.contains(QLatin1String("new_sha"))
            && shaStr(data) != c.value(QLatin1String("new_sha")).toString()) {
            log(QLatin1String("sha verification FAILED for ") + path + QLatin1String(" - skipped"));
            return false;
        }
        return true;
    }

    /* ---------- diff rendering ---------- */

    bool darkTheme() const { return palette().color(QPalette::Base).lightness() < 128; }

    QString hunksHtml(const QVector<Hunk> &hunks, int *budget) const {
        const bool dark = darkTheme();
        const QString addBg = dark ? QLatin1String("#173a24") : QLatin1String("#e6ffec");
        const QString delBg = dark ? QLatin1String("#4a1d1f") : QLatin1String("#ffebe9");
        const QString hunkBg = dark ? QLatin1String("#1f2a3a") : QLatin1String("#ddf4ff");
        const QString lnFg = dark ? QLatin1String("#7d8590") : QLatin1String("#8c959f");
        QString h = QLatin1String("<table width='100%' cellspacing='0' cellpadding='1'>");
        for (int i = 0; i < hunks.size(); ++i) {
            const Hunk &hk = hunks[i];
            h += QString(QLatin1String("<tr><td colspan='3' bgcolor='%1' style='color:%2'>&nbsp;@@ -%3,%4 +%5,%6 @@</td></tr>"))
                     .arg(hunkBg, lnFg).arg(hk.oldStart).arg(hk.oldCount).arg(hk.newStart).arg(hk.newCount);
            int ol = hk.oldCount == 0 ? hk.oldStart : hk.oldStart, nl = hk.newCount == 0 ? hk.newStart : hk.newStart;
            for (int k = 0; k < hk.lines.size(); ++k) {
                if (--(*budget) < 0) return h + QLatin1String("<tr><td colspan='3'><i>... diff too long, shortened</i></td></tr></table>");
                const DiffOp &o = hk.lines[k];
                QString text = QString::fromUtf8(o.line).toHtmlEscaped();
                text.replace(QLatin1Char('\t'), QLatin1String("    ")).replace(QLatin1Char('\r'), QString());
                if (text.isEmpty()) text = QLatin1String("&nbsp;");
                const QString bg = o.type == '+' ? addBg : (o.type == '-' ? delBg : QString());
                const QString a = o.type == '+' ? QString() : QString::number(ol++);
                const QString b = o.type == '-' ? QString() : QString::number(nl++);
                h += QString(QLatin1String("<tr%1><td align='right' style='color:%2'>%3&nbsp;</td><td align='right' style='color:%2'>%4&nbsp;</td>"
                                           "<td style='white-space:pre'>%5%6</td></tr>"))
                         .arg(bg.isEmpty() ? QString() : QLatin1String(" bgcolor='") + bg + QLatin1String("'"), lnFg, a, b)
                         .arg(QLatin1String(o.type == ' ' ? "&nbsp;" : (o.type == '+' ? "+" : "-")), text);
            }
        }
        return h + QLatin1String("</table>");
    }

    QString contentHtml(const QByteArray &oldC, const QByteArray &newC, int *budget) const {
        if (looksBinary(oldC) || looksBinary(newC))
            return QString(QLatin1String("<p><i>Binary file (%1 -> %2 bytes).</i></p>")).arg(oldC.size()).arg(newC.size());
        if (oldC == newC) return QLatin1String("<p><i>No changes.</i></p>");
        return hunksHtml(diffHunks(diffOps(oldC, newC)), budget);
    }

    /* ---------- actions ---------- */

    void saveSettings() {
        QSettings s(QLatin1String("CodeVault"), QLatin1String("VaultSync"));
        s.setValue(QLatin1String("server"), m_server->text());
        s.setValue(QLatin1String("user"),   m_user->text());
        s.setValue(QLatin1String("key"),    m_key->text());
        s.setValue(QLatin1String("repo"),   repo());
        s.setValue(QLatin1String("dir"),    m_dir->text());
        rememberRepoDir();
        QStringList items;
        for (int i = 0; i < m_repo->count(); ++i) items << m_repo->itemText(i);
        s.setValue(QLatin1String("repos"), items);
        QVariantMap acc;
        for (QMap<QString, QString>::const_iterator it = m_repoAccess.begin(); it != m_repoAccess.end(); ++it) acc.insert(it.key(), it.value());
        s.setValue(QLatin1String("repoAccess"), acc);
        configureApi();
    }

    void doTest() {
        configureApi();
        QString why;
        if (!m_api->ready(&why)) { log(why); return; }
        log(QLatin1String("Contacting server..."));
        m_api->getJson(P({kv("a", QLatin1String("hello"))}), [this](bool ok, const QJsonDocument &doc, const QByteArray &raw) {
            if (!ok) { logErr(doc, raw); return; }
            const QJsonObject o = doc.object();
            readLimits(o);
            if (o.value(QLatin1String("auth")).isObject()) {
                log(QLatin1String("Connected. Authenticated as: ") + o.value(QLatin1String("auth")).toObject().value(QLatin1String("username")).toString());
                saveSettings();
                loadRepos(false);
            } else
                log(QLatin1String("Server reachable but AUTH FAILED - check username / API key."));
        });
    }

    void loadRepos(bool verbose) {
        configureApi();
        QString why;
        if (!m_api->ready(&why)) { log(why); return; }
        m_api->getJson(P({kv("a", QLatin1String("repos"))}), [this, verbose](bool ok, const QJsonDocument &doc, const QByteArray &raw) {
            if (!ok || !doc.object().value(QLatin1String("ok")).toBool()) { logErr(doc, raw); return; }
            const QString cur = repo();
            const QJsonArray a = doc.object().value(QLatin1String("repos")).toArray();
            m_repo->blockSignals(true);
            m_repo->clear();
            m_repoAccess.clear();
            int nShared = 0, nPublic = 0;
            for (int i = 0; i < a.size(); ++i) {
                const QJsonObject r = a[i].toObject();
                const QString name = r.value(QLatin1String("repo")).toString();
                const QString kind = r.value(QLatin1String("kind")).toString();
                QString access = r.value(QLatin1String("access")).toString();
                if (access.isEmpty()) access = QLatin1String("owner");          // older server: only your own repos
                m_repoAccess.insert(name, access);
                if (kind == QLatin1String("shared")) ++nShared;
                if (kind == QLatin1String("public")) ++nPublic;
                m_repo->addItem(name);
                QString tip = r.value(QLatin1String("description")).toString();
                if (r.value(QLatin1String("private")).toBool()) tip += QLatin1String("  (private)");
                if (kind == QLatin1String("shared"))
                    tip += QLatin1String("\nShared with you - ") + (access == QLatin1String("read") ? QLatin1String("read only") : QLatin1String("read + write"));
                else if (kind == QLatin1String("public"))
                    tip += QLatin1String("\nSomeone else's public repository - read only");
                m_repo->setItemData(i, tip.trimmed(), Qt::ToolTipRole);
                if (access == QLatin1String("read")) m_repo->setItemData(i, QColor(150, 110, 20), Qt::ForegroundRole);
            }
            m_repo->setEditText(cur.isEmpty() && a.size() ? a[0].toObject().value(QLatin1String("repo")).toString() : cur);
            m_repo->blockSignals(false);
            applyAccess();
            saveSettings();
            if (nShared || nPublic)
                log(QString(QLatin1String("%1 shared with you, %2 public from other people (read-only ones are shown in brown)."))
                    .arg(nShared).arg(nPublic));
            if (verbose || a.isEmpty())
                log(QString(QLatin1String("%1 repositor%2 on the server%3."))
                    .arg(a.size()).arg(a.size() == 1 ? QLatin1String("y") : QLatin1String("ies"))
                    .arg(a.isEmpty() ? QLatin1String(" - click New... to create one") : QString()));
        });
    }

    void doNewRepo() {
        configureApi();
        QString why;
        if (!m_api->ready(&why)) { log(why); return; }
        QDialog d(this);
        d.setWindowTitle(QLatin1String("New repository"));
        QFormLayout *f = new QFormLayout(&d);
        QLineEdit *name = new QLineEdit(); name->setPlaceholderText(QLatin1String("letters, digits, . _ -"));
        name->setValidator(new QRegularExpressionValidator(QRegularExpression(QLatin1String("[A-Za-z0-9._-]{1,64}")), name));
        QLineEdit *desc = new QLineEdit();
        QCheckBox *priv = new QCheckBox(QLatin1String("Private"));
        priv->setChecked(true);
        QDialogButtonBox *bb = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
        f->addRow(QLatin1String("Name"), name);
        f->addRow(QLatin1String("Description"), desc);
        f->addRow(QString(), priv);
        f->addRow(bb);
        connect(bb, &QDialogButtonBox::accepted, &d, &QDialog::accept);
        connect(bb, &QDialogButtonBox::rejected, &d, &QDialog::reject);
        if (d.exec() != QDialog::Accepted || name->text().trimmed().isEmpty()) return;
        QJsonObject body;
        body[QLatin1String("name")] = name->text().trimmed();
        body[QLatin1String("description")] = desc->text().trimmed();
        body[QLatin1String("private")] = priv->isChecked();
        m_api->postJson(QLatin1String("create_repo"), body, [this](bool ok, const QJsonDocument &doc, const QByteArray &raw) {
            if (!ok || !doc.object().value(QLatin1String("ok")).toBool()) { logErr(doc, raw); return; }
            const QString r = doc.object().value(QLatin1String("repo")).toString();
            m_repo->addItem(r);
            m_repo->setEditText(r);
            saveSettings();
            log(QLatin1String("Created repository ") + r + QLatin1String(". Choose an empty folder (or your project folder) and Push."));
        });
    }

    /* ---------- changes list ---------- */

    QStringList selectedPaths() const {
        QStringList out;
        const QList<QTreeWidgetItem *> sel = m_tree->selectedItems();
        for (int i = 0; i < sel.size(); ++i) out << sel[i]->text(0);
        return out;
    }

    void setAllTicks(bool on) {
        m_filling = true;
        for (int i = 0; i < m_tree->topLevelItemCount(); ++i) {
            QTreeWidgetItem *it = m_tree->topLevelItem(i);
            if (!(it->flags() & Qt::ItemIsUserCheckable)) continue;
            it->setCheckState(0, on ? Qt::Checked : Qt::Unchecked);
            if (on) m_unticked.remove(it->text(0)); else m_unticked.insert(it->text(0));
        }
        m_filling = false;
        updateSummary();
    }

    void updateSummary() {
        int changed = 0, ticked = 0, conflicts = 0;
        for (QHash<QString, QString>::const_iterator it = m_states.begin(); it != m_states.end(); ++it) {
            if (it.value() == QLatin1String("synced")) continue;
            ++changed;
            if (it.value().startsWith(QLatin1String("conflict"))) ++conflicts;
            else if (!m_unticked.contains(it.key())) ++ticked;
        }
        m_summary->setText(QString(QLatin1String("  %1 changed, %2 ticked for push%3"))
                           .arg(changed).arg(ticked)
                           .arg(conflicts ? QString(QLatin1String(", <b style='color:#d1242f'>%1 conflict%2</b> (right-click)")).arg(conflicts).arg(conflicts == 1 ? "" : "s") : QString()));
    }

    void doScan(bool quiet) {
        m_lastScan = QDateTime::currentDateTime();
        const QStringList keepSel = selectedPaths();
        m_filling = true;
        m_tree->setSortingEnabled(false);
        m_tree->clear();
        m_states.clear();
        if (dir().isEmpty() || !QDir(dir()).exists()) {
            m_filling = false;
            if (!quiet) log(QLatin1String("Choose a local folder first."));
            updateSummary();
            return;
        }
        const QJsonObject st = loadState();
        const QJsonObject stFiles = st.value(QLatin1String("files")).toObject();
        const QSet<QString> conflicts = stateConflicts(st);
        QHash<QString, QByteArray> local;
        QStringList skipped;
        walkLocal(&local, &skipped);
        QHash<QString, QString> notes;
        auto add = [this, &notes](const QString &path, const QString &state, qint64 size) {
            m_states.insert(path, state);
            if (state == QLatin1String("synced") && m_hideSynced->isChecked()) return;
            const QString note = notes.value(path);
            QTreeWidgetItem *it = new QTreeWidgetItem(QStringList() << path << (note.isEmpty() ? state : state + QLatin1String(" (") + note + QLatin1Char(')'))
                                                                    << (size >= 0 ? QString::number(size) : QString()));
            QColor c;
            if (state == QLatin1String("modified")) c = QColor(210, 153, 34);
            else if (state.startsWith(QLatin1String("new"))) c = QColor(63, 185, 80);
            else if (state.startsWith(QLatin1String("deleted"))) c = QColor(248, 81, 73);
            else if (state.startsWith(QLatin1String("conflict"))) c = QColor(220, 60, 200);
            if (c.isValid()) it->setForeground(1, QBrush(c));
            if (state.startsWith(QLatin1String("conflict"))) {
                QFont bf = it->font(1); bf.setBold(true); it->setFont(1, bf);
                it->setToolTip(1, QLatin1String("Changed here and on the server. Right-click to resolve."));
            } else if (state != QLatin1String("synced")) {
                it->setFlags(it->flags() | Qt::ItemIsUserCheckable);
                it->setCheckState(0, m_unticked.contains(path) ? Qt::Unchecked : Qt::Checked);
            }
            if (size >= 0) it->setData(2, Qt::UserRole, size);
            m_tree->addTopLevelItem(it);
        };
        const QStringList paths = local.keys();
        QHash<QString, QString> states, shas;
        QHash<QString, QStringList> bySha;                 // content -> local paths (duplicate detection)
        for (int i = 0; i < paths.size(); ++i) {
            const QString &p = paths[i];
            const QByteArray c = local.value(p);
            const QString sh = shaStr(c);
            shas.insert(p, sh);
            if (!c.isEmpty()) bySha[sh].append(p);
            if (conflicts.contains(p)) states.insert(p, QLatin1String("conflict"));
            else if (!stFiles.contains(p)) states.insert(p, QLatin1String("new"));
            else if (stFiles.value(p).toString() != sh) states.insert(p, QLatin1String("modified"));
            else states.insert(p, QLatin1String("synced"));
        }
        QHash<QString, QString> deletedBySha;
        for (QJsonObject::const_iterator it = stFiles.begin(); it != stFiles.end(); ++it)
            if (!local.contains(it.key()) && !conflicts.contains(it.key())) deletedBySha.insert(it.value().toString(), it.key());
        for (int i = 0; i < paths.size(); ++i) {           // a new file with the content of a deleted one = moved
            const QString &p = paths[i];
            if (states.value(p) != QLatin1String("new")) continue;
            const QString from = deletedBySha.value(shas.value(p));
            if (!from.isEmpty()) { notes.insert(p, QLatin1String("moved from ") + from); notes.insert(from, QLatin1String("moved to ") + p); continue; }
            const QStringList same = bySha.value(shas.value(p));
            for (int k = 0; k < same.size(); ++k)
                if (same[k] != p) { notes.insert(p, QLatin1String("same content as ") + same[k]); break; }
        }
        for (int i = 0; i < paths.size(); ++i) add(paths[i], states.value(paths[i]), local.value(paths[i]).size());
        for (QJsonObject::const_iterator it = stFiles.begin(); it != stFiles.end(); ++it)
            if (!local.contains(it.key()))
                add(it.key(), conflicts.contains(it.key()) ? QLatin1String("conflict (deleted here)") : QLatin1String("deleted"), -1);
        m_tree->setSortingEnabled(true);
        m_tree->sortByColumn(0, Qt::AscendingOrder);
        for (int i = 0; i < m_tree->topLevelItemCount(); ++i)
            if (keepSel.contains(m_tree->topLevelItem(i)->text(0))) m_tree->topLevelItem(i)->setSelected(true);
        m_filling = false;
        updateSummary();
        if (!quiet) {
            log(QString(QLatin1String("Scan: %1 local file(s), base %2.")).arg(local.size())
                .arg(st.value(QLatin1String("base")).toString().left(10).isEmpty() ? QLatin1String("none (not pulled yet)")
                                                                                   : st.value(QLatin1String("base")).toString().left(10)));
        }
        if (!skipped.isEmpty() && skipped != m_lastSkipped)
            log(QString(QLatin1String("Not synced (bigger than the server's %1 MB limit): ")).arg(m_maxFile / (1024 * 1024)) + skipped.join(QLatin1String(", ")));
        m_lastSkipped = skipped;
        if (keepSel.size() == 1 && m_states.contains(keepSel.first())) showFileDiff(keepSel.first());
    }

    // base copy of a file as of the last pull/push (cache), if it is still valid
    bool baseContent(const QString &path, const QString &baseSha, QByteArray *out) {
        QByteArray c;
        if (!baseSha.isEmpty() && readFile(cacheFile(path), &c) && shaStr(c) == baseSha) { *out = c; return true; }
        return false;
    }

    void showFileDiff(const QString &path) {
        const QString state = m_states.value(path);
        const QJsonObject st = loadState();
        const QString baseSha = st.value(QLatin1String("files")).toObject().value(path).toString();
        QByteArray local, base, server;
        const bool hasLocal = readFile(localFile(path), &local);
        int budget = 8000;
        QString title = QLatin1String("<b>") + path.toHtmlEscaped() + QLatin1String("</b> - ") + state;
        QString body;
        if (state.startsWith(QLatin1String("conflict"))) {
            readFile(conflictFile(path), &server);
            title += QLatin1String(": <span style='color:#d1242f'>-</span> yours, <span style='color:#1a7f37'>+</span> server's. "
                                   "Right-click the file to keep one, or edit yours and then choose \"Keep mine\".");
            body = contentHtml(hasLocal ? local : QByteArray(), server, &budget);
        } else if (state == QLatin1String("new")) {
            body = contentHtml(QByteArray(), local, &budget);
        } else if (state == QLatin1String("deleted")) {
            body = baseContent(path, baseSha, &base) ? contentHtml(base, QByteArray(), &budget)
                                                     : QLatin1String("<p><i>Deleted locally.</i></p>");
        } else if (state == QLatin1String("modified")) {
            body = baseContent(path, baseSha, &base) ? contentHtml(base, local, &budget)
                                                     : QLatin1String("<p><i>No cached server copy to compare with. Pull once to refresh it.</i></p>");
        } else {
            body = QLatin1String("<p><i>No local changes.</i></p>");
        }
        m_diffTitle->setText(title);
        m_diff->setHtml(body);
    }

    void treeMenu(const QPoint &pt) {
        const QStringList sel = selectedPaths();
        if (sel.isEmpty()) return;
        QMenu menu(this);
        const QString first = sel.first();
        const QString state = m_states.value(first);
        bool anyConflict = false;
        for (int i = 0; i < sel.size(); ++i) if (m_states.value(sel[i]).startsWith(QLatin1String("conflict"))) anyConflict = true;
        if (anyConflict) {
            menu.addAction(QLatin1String("Resolve: use the server's version"), [this, sel]() { resolveConflicts(sel, false); });
            menu.addAction(QLatin1String("Resolve: keep mine (push will overwrite the server's)"), [this, sel]() { resolveConflicts(sel, true); });
            menu.addSeparator();
        }
        menu.addAction(QLatin1String("Revert local changes..."), [this, sel]() { doRevertLocal(sel); });
        if (sel.size() == 1) {
            if (QFileInfo(localFile(first)).isFile())
                menu.addAction(QLatin1String("Open file"), [this, first]() { QDesktopServices::openUrl(QUrl::fromLocalFile(localFile(first))); });
            menu.addAction(QLatin1String("Show folder"), [this, first]() {
                QDesktopServices::openUrl(QUrl::fromLocalFile(QFileInfo(localFile(first)).absolutePath()));
            });
            if (QFileInfo(localFile(first)).isFile())
                menu.addAction(QLatin1String("Rename / move..."), [this, first]() {
                    bool ok = false;
                    const QString to = QInputDialog::getText(this, QLatin1String("Rename / move"), QLatin1String("New path (inside the repository folder):"),
                                                             QLineEdit::Normal, first, &ok).trimmed();
                    if (ok && !to.isEmpty() && to != first) renameLocal(first, to);
                });
            if (state != QLatin1String("new"))
                menu.addAction(QLatin1String("File history"), [this, first]() {
                    m_histPath = first;
                    m_tabs->setCurrentIndex(1);
                    loadHistory();
                });
        }
        menu.exec(m_tree->viewport()->mapToGlobal(pt));
    }

    // rename / move a file in the local folder; Push then sends it to the server as one move (its history follows it there)
    bool renameLocal(const QString &from, const QString &toIn) {
        QString to = QDir::cleanPath(QString(toIn).replace(QLatin1Char('\\'), QLatin1Char('/')));
        while (to.startsWith(QLatin1Char('/'))) to.remove(0, 1);
        if (to.isEmpty() || to == QLatin1String(".") || to.startsWith(QLatin1String("../")) || to == QLatin1String("..") || to.startsWith(QLatin1String(".vault"))) {
            QMessageBox::warning(this, QLatin1String("Rename / move"), QLatin1String("That path is not inside the repository folder.")); return false;
        }
        const QString src = localFile(from), dstf = localFile(to);
        if (QFileInfo(dstf).exists()) { QMessageBox::warning(this, QLatin1String("Rename / move"), to + QLatin1String(" already exists.")); return false; }
        QDir().mkpath(QFileInfo(dstf).absolutePath());
        if (!QFile::rename(src, dstf)) { QMessageBox::warning(this, QLatin1String("Rename / move"), QLatin1String("Couldn't rename ") + from + QLatin1String(".")); return false; }
        log(QLatin1String("renamed ") + from + QLatin1String(" -> ") + to + QLatin1String(" here - Push sends it as a move"));
        doScan(true);
        return true;
    }

    void resolveConflicts(const QStringList &paths, bool keepMine) {
        const QJsonObject st = loadState();
        QSet<QString> conflicts = stateConflicts(st);
        int n = 0;
        for (int i = 0; i < paths.size(); ++i) {
            const QString &p = paths[i];
            if (!conflicts.contains(p)) continue;
            if (!keepMine) {
                QByteArray server;
                if (!readFile(conflictFile(p), &server)) continue;
                toTrash(p);
                writeFile(localFile(p), server);
            }
            QFile::remove(conflictFile(p));
            conflicts.remove(p);
            ++n;
        }
        saveState(st.value(QLatin1String("base")).toString(), st.value(QLatin1String("files")).toObject(), conflicts);
        if (n) log(QString(QLatin1String("Resolved %1 conflict(s): %2.")).arg(n)
                   .arg(keepMine ? QLatin1String("kept your version (Push to send it)")
                                 : QLatin1String("took the server's version (yours is in .vault/trash/") + m_trashStamp + QLatin1String(")")));
        m_trashStamp.clear();
        doScan(true);
    }

    /* ---------- revert local changes ---------- */

    void doRevertLocal(const QStringList &sel) {
        if (sel.isEmpty()) { log(QLatin1String("Select the file(s) to revert in the list first.")); return; }
        QStringList todo, untracked, conflicts;
        for (int i = 0; i < sel.size(); ++i) {
            const QString s = m_states.value(sel[i]);
            if (s == QLatin1String("modified") || s == QLatin1String("deleted")) todo << sel[i];
            else if (s == QLatin1String("new")) untracked << sel[i];
            else if (s.startsWith(QLatin1String("conflict"))) conflicts << sel[i];
        }
        if (todo.isEmpty() && untracked.isEmpty() && conflicts.isEmpty()) { log(QLatin1String("Nothing to revert: the selected files have no local changes.")); return; }
        QString text = QLatin1String("Undo your local changes?\n\n");
        if (!todo.isEmpty()) text += QLatin1String("Put back the last pulled version of:\n  ") + todo.join(QLatin1String("\n  ")) + QLatin1String("\n\n");
        if (!untracked.isEmpty()) text += QLatin1String("Remove these new (never pushed) files:\n  ") + untracked.join(QLatin1String("\n  ")) + QLatin1String("\n\n");
        if (!conflicts.isEmpty()) text += QLatin1String("Take the server's version of:\n  ") + conflicts.join(QLatin1String("\n  ")) + QLatin1String("\n\n");
        text += QLatin1String("Your current versions are copied to .vault/trash/ first.");
        if (QMessageBox::question(this, QLatin1String("Revert local changes"), text) != QMessageBox::Yes) return;
        if (!conflicts.isEmpty()) resolveConflicts(conflicts, false);
        for (int i = 0; i < untracked.size(); ++i) { toTrash(untracked[i]); QFile::remove(localFile(untracked[i])); }
        revertNext(todo, 0, untracked.size() + conflicts.size());
    }

    void revertNext(const QStringList &todo, int i, int done) {
        if (i >= todo.size()) {
            if (done) log(QString(QLatin1String("Reverted %1 file(s). Previous versions: .vault/trash/%2")).arg(done).arg(m_trashStamp));
            m_trashStamp.clear();
            doScan(true);
            return;
        }
        const QString path = todo[i];
        const QString baseSha = loadState().value(QLatin1String("files")).toObject().value(path).toString();
        QByteArray base;
        if (baseContent(path, baseSha, &base)) {
            toTrash(path); writeFile(localFile(path), base);
            revertNext(todo, i + 1, done + 1);
            return;
        }
        configureApi();
        QString why;
        if (!m_api->ready(&why)) { log(why); return; }
        m_api->getFile(repo(), path, [this, todo, i, done, path, baseSha](bool ok, const QByteArray &data, const QByteArray &) {
            if (ok && shaStr(data) == baseSha) {
                toTrash(path); writeFile(localFile(path), data); writeFile(cacheFile(path), data);
                revertNext(todo, i + 1, done + 1);
            } else {
                log(QLatin1String("Can't revert ") + path + QLatin1String(": the server has a newer version. Pull first (or use History -> Restore)."));
                revertNext(todo, i + 1, done);
            }
        });
    }

    /* ---------- pull ---------- */

    void doPull(std::function<void()> then = std::function<void()>()) {
        if (!ready()) return;
        const QJsonObject st = loadState();
        const QString base = st.value(QLatin1String("base")).toString();
        if (base.isEmpty()) {
            QHash<QString, QByteArray> local;
            walkLocal(&local);
            if (!local.isEmpty())
                log(QLatin1String("First pull into a folder that already has files: files that differ from the server are kept and marked CONFLICT."));
        }
        log(QLatin1String("Pulling..."));
        m_api->getJson(P({kv("a", QLatin1String("pull")), kv("repo", repo()), kv("base", base), kv("moves", QLatin1String("1"))}),
            [this, st, base, then](bool ok, const QJsonDocument &d, const QByteArray &raw) {
            if (!ok || !d.object().value(QLatin1String("ok")).toBool()) { logErr(d, raw); return; }
            const QJsonObject p = d.object();
            readLimits(p);
            m_pull = PullRun();
            m_pull.changes  = p.value(QLatin1String("changes")).toArray();
            m_pull.head     = p.value(QLatin1String("head")).toString();
            m_pull.snapshot = p.value(QLatin1String("snapshot")).toBool();
            m_pull.oldBase  = base;
            m_pull.oldFiles = st.value(QLatin1String("files")).toObject();
            m_pull.files    = m_pull.snapshot ? QJsonObject() : m_pull.oldFiles;
            m_pull.conflicts = stateConflicts(st);
            m_pull.then = then;
            pullStep(0);
        });
    }

    void pullStep(int i) {
        if (i >= m_pull.changes.size()) { finishPull(); return; }
        const QJsonObject c = m_pull.changes[i].toObject();
        const QString action = c.value(QLatin1String("action")).toString();
        const QString path   = c.value(QLatin1String("path")).toString();
        const QString newSha = c.value(QLatin1String("new_sha")).toString();
        const QString fp = localFile(path);
        if (path.isEmpty() || path.contains(QLatin1String("..")) || path.startsWith(QLatin1String(".vault/"))) {
            log(QLatin1String("skipped unsafe path from server: ") + path); ++m_pull.problems; pullStep(i + 1); return;
        }
        QByteArray local;
        const bool exists = QFileInfo(fp).isFile() && readFile(fp, &local);
        const QString localSha = exists ? shaStr(local) : QString();
        const QString baseSha = m_pull.oldFiles.value(path).toString();
        // "edited" = differs from what we last got from the server (or was deleted here)
        const bool edited = exists ? (baseSha.isEmpty() || localSha != baseSha) : !baseSha.isEmpty();

        if (action == QLatin1String("move")) {
            const QString from = c.value(QLatin1String("from")).toString();
            if (from.isEmpty() || from.contains(QLatin1String("..")) || from.startsWith(QLatin1String(".vault/"))) {
                log(QLatin1String("skipped unsafe move from server: ") + from); ++m_pull.problems; pullStep(i + 1); return;
            }
            const QString ffp = localFile(from);
            if (QFileInfo(ffp).isFile() && !QFileInfo(fp).exists()) {
                QDir().mkpath(QFileInfo(fp).absolutePath());
                if (QFile::rename(ffp, fp)) { ++m_pull.applied; log(QLatin1String("moved ") + from + QLatin1String(" -> ") + path + QLatin1String(" (renamed on the server)")); }
                else { log(QLatin1String("couldn't move ") + from + QLatin1String(" -> ") + path); ++m_pull.problems; }
            } else if (QFileInfo(ffp).isFile()) {
                log(QLatin1String("can't move ") + from + QLatin1String(" -> ") + path + QLatin1String(": ") + path + QLatin1String(" already exists here - both kept"));
                ++m_pull.problems;
            }
            if (QFileInfo(cacheFile(from)).isFile()) {
                QDir().mkpath(QFileInfo(cacheFile(path)).absolutePath()); QFile::remove(cacheFile(path)); QFile::rename(cacheFile(from), cacheFile(path));
            }
            const QString was = m_pull.oldFiles.value(from).toString();
            m_pull.oldFiles.remove(from); m_pull.files.remove(from);
            if (!was.isEmpty()) { m_pull.oldFiles[path] = was; m_pull.files[path] = was; }
            if (m_pull.conflicts.contains(from)) {
                m_pull.conflicts.remove(from); m_pull.conflicts.insert(path); QFile::rename(conflictFile(from), conflictFile(path));
            }
            pullStep(i + 1);
            return;
        }
        if (action == QLatin1String("delete")) {
            m_pull.files.remove(path);
            QFile::remove(cacheFile(path));
            if (exists && edited) log(QLatin1String("kept your edited ") + path + QLatin1String(" (deleted on the server) - it now shows as new"));
            else if (exists) { QFile::remove(fp); ++m_pull.applied; }
            m_pull.conflicts.remove(path); QFile::remove(conflictFile(path));
            pullStep(i + 1);
            return;
        }
        if (exists && localSha == newSha) {                      // already the same as the server
            writeFile(cacheFile(path), local);
            m_pull.files[path] = newSha;
            m_pull.conflicts.remove(path); QFile::remove(conflictFile(path));
            pullStep(i + 1);
            return;
        }
        auto haveServer = [this, i, path, fp, exists, edited, local, newSha, c, action](const QByteArray &server) {
            writeFile(cacheFile(path), server);
            m_pull.files[path] = newSha;
            if (!edited) {
                if (writeFile(fp, server)) ++m_pull.applied;
                else { log(QLatin1String("write failed: ") + path); ++m_pull.problems; }
            } else {
                bool merged = false;
                if (exists && action == QLatin1String("modify") && !c.value(QLatin1String("diff")).toString().isEmpty() && !looksBinary(local)) {
                    QByteArray out; QString err;
                    // the server's change (base -> server) applied on top of your edited file
                    if (applyUnifiedDiff(local, parseUnifiedDiff(c.value(QLatin1String("diff")).toString().toUtf8()), &out, &err, 50)) {
                        writeFile(fp, out);
                        merged = true; ++m_pull.merged;
                        log(QLatin1String("merged the server's changes into your edited ") + path);
                    }
                }
                if (!merged) {
                    writeFile(conflictFile(path), server);
                    m_pull.conflicts.insert(path); m_pull.newConflicts.insert(path);
                    log(QLatin1String("CONFLICT ") + path + (exists ? QLatin1String(": changed here and on the server (same lines) - yours is kept")
                                                                     : QLatin1String(": deleted here but changed on the server")));
                }
            }
            pullStep(i + 1);
        };
        if (c.value(QLatin1String("fetch")).toBool()) {          // big file: download it by itself
            log(QString(QLatin1String("Downloading %1 (%2 MB)...")).arg(path).arg(c.value(QLatin1String("size")).toDouble() / 1048576.0, 0, 'f', 1));
            m_api->getFile(repo(), path, [this, i, path, newSha, haveServer](bool ok, const QByteArray &data, const QByteArray &) {
                if (ok && shaStr(data) == newSha) { haveServer(data); return; }
                log(QLatin1String("couldn't get ") + path + (ok ? QLatin1String(" (it changed on the server meanwhile)") : QLatin1String(" (download failed)"))
                    + QLatin1String(" - pull again"));
                ++m_pull.problems; m_pull.retry = true;
                pullStep(i + 1);
            });
            return;
        }
        if (action == QLatin1String("create")) {
            const QByteArray data = QByteArray::fromBase64(c.value(QLatin1String("content_b64")).toString().toLatin1());
            if (!verifySha(data, c, path)) { ++m_pull.problems; m_pull.retry = true; pullStep(i + 1); return; }
            haveServer(data);
            return;
        }
        if (action != QLatin1String("modify")) { pullStep(i + 1); return; }
        // modify: rebuild the server version from our base copy + the diff, or download it
        QByteArray baseC; bool haveBase = false;
        if (exists && !edited) { baseC = local; haveBase = true; }
        else haveBase = baseContent(path, baseSha, &baseC);
        if (haveBase) {
            QByteArray out; QString err;
            if (applyUnifiedDiff(baseC, parseUnifiedDiff(c.value(QLatin1String("diff")).toString().toUtf8()), &out, &err) && shaStr(out) == newSha) {
                haveServer(out);
                return;
            }
        }
        m_api->getFile(repo(), path, [this, i, path, newSha, haveServer](bool ok, const QByteArray &data, const QByteArray &) {
            if (ok && shaStr(data) == newSha) { haveServer(data); return; }
            log(QLatin1String("couldn't get ") + path + (ok ? QLatin1String(" (it changed on the server meanwhile)") : QLatin1String(" (download failed)"))
                + QLatin1String(" - pull again"));
            ++m_pull.problems; m_pull.retry = true;
            pullStep(i + 1);
        });
    }

    void finishPull() {
        // if something couldn't be fetched, keep the old base so the next pull sends it again
        const QString base = m_pull.retry ? m_pull.oldBase : m_pull.head;
        saveState(base, m_pull.files, m_pull.conflicts);
        log(QString(QLatin1String("Pull finished%1: %2 file(s) updated%3%4%5. Base is now %6."))
            .arg(m_pull.snapshot ? QLatin1String(" (full copy)") : QString())
            .arg(m_pull.applied)
            .arg(m_pull.merged ? QString(QLatin1String(", %1 merged with your edits")).arg(m_pull.merged) : QString())
            .arg(m_pull.newConflicts.isEmpty() ? QString() : QString(QLatin1String(", %1 CONFLICT(S)")).arg(m_pull.newConflicts.size()))
            .arg(m_pull.problems ? QString(QLatin1String(", %1 problem(s)")).arg(m_pull.problems) : QString())
            .arg(base.left(10).isEmpty() ? QLatin1String("none") : base.left(10)));
        doScan(true);
        if (!m_pull.newConflicts.isEmpty()) {
            QStringList l = m_pull.newConflicts.values(); l.sort();
            QMessageBox::warning(this, QLatin1String("Conflicts"),
                QLatin1String("These files changed both here and on the server in the same place:\n\n  ") + l.join(QLatin1String("\n  "))
                + QLatin1String("\n\nYour versions were NOT overwritten. Click a file to compare (- yours, + server's), then right-click it:\n"
                                "- \"use the server's version\", or\n- fix your file and \"keep mine\", then Push."));
        }
        std::function<void()> then = m_pull.then;
        m_pull.then = std::function<void()>();
        if (then && !m_pull.retry) then();
    }

    /* ---------- push ---------- */

    void doPush() {
        if (!ready()) return;
        if (readOnly()) { log(QLatin1String("You have read-only access to ") + repo() + QLatin1String(" - you can pull it, but not push. Ask its owner for write access.")); return; }
        doScan(true);
        QStringList chosen, conflicted;
        for (QHash<QString, QString>::const_iterator it = m_states.begin(); it != m_states.end(); ++it) {
            if (it.value() == QLatin1String("synced")) continue;
            if (it.value().startsWith(QLatin1String("conflict"))) { conflicted << it.key(); continue; }
            if (!m_unticked.contains(it.key())) chosen << it.key();
        }
        if (!conflicted.isEmpty()) log(QLatin1String("Not pushed (resolve the conflict first, right-click): ") + conflicted.join(QLatin1String(", ")));
        if (chosen.isEmpty()) { log(QLatin1String("Nothing to push - no ticked changes.")); return; }
        QString msg = m_msg->text().trimmed();
        if (msg.isEmpty()) msg = QLatin1String("update from VaultSync");
        const QJsonObject st = loadState();
        const QString base = st.value(QLatin1String("base")).toString();
        log(QLatin1String("Checking the server..."));
        m_api->getJson(P({kv("a", QLatin1String("manifest")), kv("repo", repo())}),
            [this, msg, chosen, st, base](bool ok, const QJsonDocument &doc, const QByteArray &raw) {
            if (!ok || !doc.object().value(QLatin1String("ok")).toBool()) { logErr(doc, raw); return; }
            const QString head = doc.object().value(QLatin1String("head")).toString();   // "" = empty repo
            readLimits(doc.object());
            if (head != base) {
                // pushing now could overwrite changes we haven't seen: pull (and merge) first
                const QMessageBox::StandardButton b = QMessageBox::question(this, QLatin1String("Pull first"),
                    QLatin1String("The server has changes you haven't pulled yet.\n\nPull now? Your edits are kept and merged; "
                                  "then check the list and Push again."));
                if (b == QMessageBox::Yes) doPull();
                else log(QLatin1String("Push cancelled: pull first."));
                return;
            }
            const QJsonObject stFiles = st.value(QLatin1String("files")).toObject();
            m_items.clear();
            for (int i = 0; i < chosen.size(); ++i) {
                const QString &p = chosen[i];
                const QString state = m_states.value(p);
                Item it; it.path = p;
                if (state == QLatin1String("deleted")) {
                    it.action = QLatin1String("delete"); it.oldSha = stFiles.value(p).toString();
                } else {
                    QByteArray c;
                    if (!readFile(localFile(p), &c)) { log(QLatin1String("can't read ") + p); continue; }
                    if (c.size() > m_maxFile) { log(QString(QLatin1String("%1 is bigger than the server's %2 MB limit - not pushed")).arg(p).arg(m_maxFile / 1048576)); continue; }
                    it.content = c; it.newSha = shaStr(c);
                    it.blob = c.size() > m_inline;                // big: uploaded on its own first
                    if (state == QLatin1String("new") || !stFiles.contains(p)) it.action = QLatin1String("create");
                    else {
                        it.action = QLatin1String("modify"); it.oldSha = stFiles.value(p).toString();
                        if (it.blob || looksBinary(c)) it.forceFull = true; else it.needFetch = true;
                    }
                }
                m_items.append(it);
            }
            if (m_items.isEmpty()) { log(QLatin1String("Nothing to push.")); return; }
            {   // renames: a new file with exactly the content of a tracked file that is gone here travels as ONE move
                QHash<QString, QString> goneBySha;          // sha -> tracked path missing here
                for (QJsonObject::const_iterator g = stFiles.begin(); g != stFiles.end(); ++g)
                    if (!QFileInfo(localFile(g.key())).exists() && !goneBySha.contains(g.value().toString())) goneBySha.insert(g.value().toString(), g.key());
                QSet<QString> movedFrom;
                for (int i = 0; i < m_items.size(); ++i) {
                    Item &it = m_items[i];
                    if (it.action != QLatin1String("create")) continue;
                    const QString from = goneBySha.value(it.newSha);
                    if (from.isEmpty() || movedFrom.contains(from)) continue;
                    it.action = QLatin1String("move"); it.from = from; it.oldSha = it.newSha; it.blob = false;
                    movedFrom.insert(from);
                }
                for (int i = m_items.size() - 1; i >= 0; --i)        // the delete of a moved file is part of the move
                    if (m_items[i].action == QLatin1String("delete") && movedFrom.contains(m_items[i].path)) m_items.removeAt(i);
            }
            int nc = 0, nm = 0, nd = 0, nv = 0;
            for (int i = 0; i < m_items.size(); ++i) {
                if (m_items[i].action == QLatin1String("create")) ++nc;
                else if (m_items[i].action == QLatin1String("modify")) ++nm;
                else if (m_items[i].action == QLatin1String("move")) ++nv;
                else ++nd;
            }
            log(QString(QLatin1String("Pushing %1 new, %2 modified, %3 deleted%4...")).arg(nc).arg(nm).arg(nd)
                .arg(nv ? QString(QLatin1String(", %1 renamed/moved")).arg(nv) : QString()));
            resolveOldContents(0, head, msg);
        });
    }

    void resolveOldContents(int i, const QString &head, const QString &msg) {
        while (i < m_items.size() && !m_items[i].needFetch) ++i;
        if (i >= m_items.size()) { uploadBlobs(0, head, msg); return; }
        Item &it = m_items[i];
        QByteArray cached;
        if (baseContent(it.path, it.oldSha, &cached)) {
            it.oldContent = cached;
            it.haveOld = true;
            resolveOldContents(i + 1, head, msg);
            return;
        }
        log(QLatin1String("Fetching server copy of ") + it.path + QLatin1String(" (diff base)..."));
        m_api->getFile(repo(), it.path, [this, i, head, msg](bool ok, const QByteArray &data, const QByteArray &shaHeader) {
            if (!ok || shaStr(data) != m_items[i].oldSha) {
                m_items[i].forceFull = true;                 // the server checks old_sha anyway
            } else {
                Q_UNUSED(shaHeader)
                m_items[i].oldContent = data;
                m_items[i].haveOld = true;
            }
            resolveOldContents(i + 1, head, msg);
        });
    }

    void uploadBlobs(int i, const QString &head, const QString &msg) {
        while (i < m_items.size() && !m_items[i].blob) ++i;
        if (i >= m_items.size()) { sendPush(head, msg); return; }
        const Item &it = m_items[i];
        log(QString(QLatin1String("Uploading %1 (%2 MB)...")).arg(it.path).arg(it.content.size() / 1048576.0, 0, 'f', 1));
        m_api->postRaw(P({kv("a", QLatin1String("blob")), kv("repo", repo()), kv("sha", it.newSha)}), it.content,
            [this, i, head, msg](bool ok, const QJsonDocument &doc, const QByteArray &raw) {
            if (!ok || !doc.object().value(QLatin1String("ok")).toBool()) {
                log(QLatin1String("Push cancelled: upload of ") + m_items[i].path + QLatin1String(" failed: ") + errText(doc, raw));
                return;
            }
            uploadBlobs(i + 1, head, msg);
        });
    }

    void sendPush(const QString &head, const QString &msg) {
        QJsonArray files;
        for (int i = 0; i < m_items.size(); ++i) {
            const Item &it = m_items[i];
            QJsonObject f;
            f[QLatin1String("action")] = it.action;
            f[QLatin1String("path")]   = it.path;
            if (it.blob && it.action != QLatin1String("delete")) {     // content already sent with ?a=blob
                f[QLatin1String("blob")] = true;
                f[QLatin1String("new_sha")] = it.newSha;
                if (it.action == QLatin1String("modify")) f[QLatin1String("old_sha")] = it.oldSha;
            } else if (it.action == QLatin1String("create")) {
                f[QLatin1String("content_b64")] = QString::fromLatin1(it.content.toBase64());
                f[QLatin1String("new_sha")]     = it.newSha;
            } else if (it.action == QLatin1String("delete")) {
                f[QLatin1String("old_sha")] = it.oldSha;
            } else if (it.action == QLatin1String("move")) {   // renamed: the server keeps it as a move (history follows)
                f[QLatin1String("from")] = it.from;
                f[QLatin1String("old_sha")] = it.oldSha;
            } else {                                        // modify
                f[QLatin1String("old_sha")] = it.oldSha;
                f[QLatin1String("new_sha")] = it.newSha;
                // Windows (CRLF) files go whole: the diff format of client and server drops the \r
                bool useDiff = it.haveOld && !it.forceFull && !looksBinary(it.content)
                               && !it.content.contains('\r') && !it.oldContent.contains('\r');
                if (useDiff) {
                    const QByteArray d = makeUnifiedDiff(it.oldContent, it.content, it.path.toUtf8());
                    const QString ds = QString::fromUtf8(d);
                    if (ds.toUtf8() != d) useDiff = false;  // non-UTF8 safety -> full content
                    else f[QLatin1String("diff")] = ds;
                }
                if (!useDiff)
                    f[QLatin1String("content_b64")] = QString::fromLatin1(it.content.toBase64());
            }
            files.append(f);
        }
        QJsonObject payload;
        payload[QLatin1String("repo")]        = repo();
        payload[QLatin1String("base_commit")] = head;       // "" on first push to empty repo
        payload[QLatin1String("message")]     = msg;
        payload[QLatin1String("files")]       = files;
        m_api->postJson(QLatin1String("push"), payload,
            [this](bool ok, const QJsonDocument &doc, const QByteArray &raw) {
            if (!ok || !doc.object().value(QLatin1String("ok")).toBool()) { logErr(doc, raw); return; }
            const QString commit = doc.object().value(QLatin1String("commit")).toString();
            const QJsonObject st = loadState();
            QJsonObject files = st.value(QLatin1String("files")).toObject();
            for (int i = 0; i < m_items.size(); ++i) {      // our state = old state + what we just pushed
                const Item &it = m_items[i];
                if (it.action == QLatin1String("delete")) { QFile::remove(cacheFile(it.path)); files.remove(it.path); }
                else {
                    if (it.action == QLatin1String("move")) { QFile::remove(cacheFile(it.from)); files.remove(it.from); }
                    writeFile(cacheFile(it.path), it.content); files[it.path] = it.newSha;
                }
            }
            saveState(commit, files, stateConflicts(st));
            log(QString(QLatin1String("Push OK - commit %1 (%2 file(s)).")).arg(commit.left(10)).arg(m_items.size()));
            m_msg->clear();
            doScan(true);
            m_histLoadedFor.clear();
            if (m_tabs->currentIndex() == 1) loadHistory();
        });
    }

    /* ---------- apply a patch file ---------- */

    void doApplyPatch(const QString &givenFile) {
        if (dir().isEmpty()) { log(QLatin1String("Set the local folder first.")); return; }
        QString fn = givenFile;
        if (fn.isEmpty())
            fn = QFileDialog::getOpenFileName(this, QLatin1String("Apply patch"), QString(),
                                              QLatin1String("Patches (*.diff *.patch *.txt);;All files (*)"));
        if (fn.isEmpty()) return;
        QByteArray text;
        if (!readFile(fn, &text)) { log(QLatin1String("Can't read ") + fn); return; }
        const QVector<PatchFile> pf = parsePatch(text);
        // plan it against the local folder
        struct R { QString path, from, action, error; QByteArray after; };
        QVector<R> res;
        QHash<QString, QByteArray> work; QSet<QString> gone;   // results of earlier entries
        auto exists = [&](const QString &p) { return !gone.contains(p) && (work.contains(p) || QFileInfo(localFile(p)).isFile()); };
        auto content = [&](const QString &p) { if (work.contains(p)) return work.value(p); QByteArray d; readFile(localFile(p), &d); return d; };
        auto resolve = [&](const QString &p0, bool git) -> QString {
            QString p = QDir::fromNativeSeparators(p0);
            const QString strip1 = p.contains(QLatin1Char('/')) ? p.mid(p.indexOf(QLatin1Char('/')) + 1) : p;
            QStringList cands;
            if (git) cands << strip1; else cands << p << strip1;
            for (int i = 0; i < cands.size(); ++i) if (exists(QDir::cleanPath(cands[i]))) return QDir::cleanPath(cands[i]);
            return QDir::cleanPath((git || p.startsWith(QLatin1String("a/")) || p.startsWith(QLatin1String("b/"))) ? strip1 : p);
        };
        bool allOk = !pf.isEmpty();
        for (int i = 0; i < pf.size(); ++i) {
            const PatchFile &e = pf[i];
            if (!e.hasOld && !e.hasNew) continue;
            const QString oldP = e.hasOld ? resolve(e.oldPath, e.git) : QString();
            const QString newP = e.hasNew ? resolve(e.newPath, e.git) : QString();
            R r; r.path = e.hasNew ? newP : oldP; r.action = QLatin1String("modify");
            const bool bad = (e.hasOld && (oldP.startsWith(QLatin1String("..")) || oldP.startsWith(QLatin1Char('/')) || oldP.startsWith(QLatin1String(".vault"))))
                          || (e.hasNew && (newP.startsWith(QLatin1String("..")) || newP.startsWith(QLatin1Char('/')) || newP.startsWith(QLatin1String(".vault"))));
            if (bad) r.error = QLatin1String("path outside the folder");
            else if (e.binary) r.error = QLatin1String("binary patch (not supported - copy the file instead)");
            else if (!e.hasOld) {
                r.action = QLatin1String("create");
                if (exists(newP)) r.error = QLatin1String("already exists");
                else {
                    QList<QByteArray> lines; bool nonl = false;
                    for (int h = 0; h < e.hunks.size(); ++h) {
                        for (int k = 0; k < e.hunks[h].lines.size(); ++k) if (e.hunks[h].lines[k].type == '+') lines << e.hunks[h].lines[k].line;
                        if (e.hunks[h].newNoNl) nonl = true;
                    }
                    r.after = lines.isEmpty() ? QByteArray() : joinLines(lines) + (nonl ? "" : "\n");
                }
            } else if (!e.hasNew) {
                r.action = QLatin1String("delete");
                if (!exists(oldP)) r.error = QLatin1String("not in your folder");
            } else {
                if (oldP != newP) { r.action = QLatin1String("rename"); r.from = oldP; }
                if (!exists(oldP)) r.error = QLatin1String("not in your folder");
                else if (oldP != newP && exists(newP)) r.error = QLatin1String("rename target already exists");
                else {
                    const QByteArray cur = content(oldP);
                    QString err;
                    if (looksBinary(cur)) r.error = QLatin1String("binary file");
                    else if (!applyStdPatch(cur, e.hunks, &r.after, &err)) r.error = err + QLatin1String(" (your file differs from what the patch expects)");
                }
            }
            if (r.error.isEmpty()) {
                if (r.action == QLatin1String("delete")) { gone.insert(oldP); work.remove(oldP); }
                else {
                    if (r.action == QLatin1String("rename")) { gone.insert(oldP); work.remove(oldP); }
                    gone.remove(r.path); work.insert(r.path, r.after);
                }
            } else allOk = false;
            res.append(r);
        }
        if (res.isEmpty()) {
            QMessageBox::warning(this, QLatin1String("Apply patch"), QLatin1String("No changes found in that file. Expected a unified diff (lines starting with ---, +++ and @@)."));
            return;
        }
        QString details; int okCount = 0;
        for (int i = 0; i < res.size(); ++i) {
            const R &r = res[i];
            details += (r.error.isEmpty() ? QLatin1String("OK    ") : QLatin1String("FAIL  ")) + r.action + QLatin1String("  ")
                     + (r.from.isEmpty() ? r.path : r.from + QLatin1String(" -> ") + r.path)
                     + (r.error.isEmpty() ? QString() : QLatin1String("  -  ") + r.error) + QLatin1Char('\n');
            if (r.error.isEmpty()) ++okCount;
        }
        QMessageBox box(this);
        box.setWindowTitle(QLatin1String("Apply patch - ") + QFileInfo(fn).fileName());
        box.setIcon(allOk ? QMessageBox::Question : QMessageBox::Warning);
        box.setText(QString(QLatin1String("%1 file(s) in the patch: %2 apply cleanly%3."))
                    .arg(res.size()).arg(okCount).arg(allOk ? QString() : QString(QLatin1String(", %1 don't")).arg(res.size() - okCount)));
        box.setInformativeText(allOk ? QLatin1String("Apply to your folder (then review and Push), or straight to the server as a commit?")
                                     : QLatin1String("Nothing is changed unless every file applies. You can still try it on the server (it checks against the server's files)."));
        box.setDetailedText(details);
        QPushButton *local = box.addButton(QLatin1String("Apply to my folder"), QMessageBox::AcceptRole);
        QPushButton *server = box.addButton(QLatin1String("Apply on the server"), QMessageBox::ActionRole);
        box.addButton(QMessageBox::Cancel);
        local->setEnabled(allOk);
        if (!allOk) box.setDefaultButton(QMessageBox::Cancel);
        box.exec();
        if (box.clickedButton() == local) {
            for (int i = 0; i < res.size(); ++i) {
                const R &r = res[i];
                if (r.action == QLatin1String("delete") || r.action == QLatin1String("rename")) {
                    const QString o = r.action == QLatin1String("delete") ? r.path : r.from;
                    toTrash(o); QFile::remove(localFile(o));
                    if (r.action == QLatin1String("delete")) continue;
                }
                if (QFileInfo(localFile(r.path)).isFile()) toTrash(r.path);
                writeFile(localFile(r.path), r.after);
            }
            log(QString(QLatin1String("Patch applied to %1 file(s) in your folder (old versions in .vault/trash/%2). Review the changes, then Push."))
                .arg(res.size()).arg(m_trashStamp));
            m_trashStamp.clear();
            if (m_msg->text().trimmed().isEmpty()) m_msg->setText(QLatin1String("Apply ") + QFileInfo(fn).fileName());
            doScan(true);
        } else if (box.clickedButton() == server) {
            if (!ready()) return;
            QJsonObject body;
            body[QLatin1String("repo")] = repo();
            body[QLatin1String("patch")] = QString::fromUtf8(text);
            body[QLatin1String("message")] = QLatin1String("Apply ") + QFileInfo(fn).fileName();
            m_api->postJson(QLatin1String("apply_patch"), body, [this](bool ok, const QJsonDocument &doc, const QByteArray &raw) {
                const QJsonObject o = doc.object();
                if (!ok || !o.value(QLatin1String("ok")).toBool()) {
                    QString lines;
                    const QJsonArray fl = o.value(QLatin1String("files")).toArray();
                    for (int i = 0; i < fl.size(); ++i) {
                        const QJsonObject f = fl[i].toObject();
                        if (!f.value(QLatin1String("error")).toString().isEmpty())
                            lines += QLatin1String("\n  ") + f.value(QLatin1String("path")).toString() + QLatin1String(": ") + f.value(QLatin1String("error")).toString();
                    }
                    log(QLatin1String("Server didn't apply the patch: ") + errText(doc, raw) + lines);
                    return;
                }
                log(QLatin1String("Patch applied on the server as commit ") + o.value(QLatin1String("commit")).toString().left(10) + QLatin1String(". Pulling it..."));
                m_histLoadedFor.clear();
                doPull();
            });
        }
    }

    /* ---------- history ---------- */

    QString histKey() const { return repo() + QLatin1Char('|') + m_histPath; }

    void loadHistory() {
        configureApi();
        QString why;
        if (!m_api->ready(&why) || !requireRepo()) { if (!why.isEmpty()) log(why); return; }
        m_histLoadedFor = histKey();
        const bool fileMode = !m_histPath.isEmpty();
        m_histTitle->setText(fileMode ? QLatin1String("Versions of <b>") + m_histPath.toHtmlEscaped() + QLatin1String("</b>")
                                      : QLatin1String("Commits of <b>") + repo().toHtmlEscaped() + QLatin1String("</b>"));
        m_btnHistAll->setVisible(fileMode);
        m_hist->setHeaderLabels(QStringList() << QLatin1String("Commit") << QLatin1String("Message") << QLatin1String("Author")
                                              << QLatin1String("When") << QLatin1String(fileMode ? "Change" : "Files"));
        Params ps = P({kv("a", QLatin1String("log")), kv("repo", repo()), kv("limit", QLatin1String("300"))});
        if (fileMode) ps << kv("path", m_histPath);
        m_api->getJson(ps, [this, fileMode](bool ok, const QJsonDocument &doc, const QByteArray &raw) {
            m_hist->clear(); m_histDiff->clear();
            if (!ok || !doc.object().value(QLatin1String("ok")).toBool()) { logErr(doc, raw); return; }
            const QJsonArray a = doc.object().value(QLatin1String(fileMode ? "versions" : "commits")).toArray();
            for (int i = 0; i < a.size(); ++i) {
                const QJsonObject c = a[i].toObject();
                const QString hash = c.value(QLatin1String(fileMode ? "commit" : "hash")).toString();
                const QString when = QDateTime::fromSecsSinceEpoch(c.value(QLatin1String("time")).toVariant().toLongLong()).toString(QLatin1String("yyyy-MM-dd HH:mm"));
                QString last = fileMode ? c.value(QLatin1String("action")).toString() + (c.value(QLatin1String("current")).toBool() ? QLatin1String(" (current)") : QString())
                                        : QString::number(c.value(QLatin1String("files")).toInt());
                QTreeWidgetItem *it = new QTreeWidgetItem(QStringList() << hash.left(8) << c.value(QLatin1String("message")).toString().split(QLatin1Char('\n')).first()
                                                                        << c.value(QLatin1String("author")).toString() << when << last);
                it->setData(0, Qt::UserRole, hash);
                it->setData(0, Qt::UserRole + 1, c.value(QLatin1String("version_id")).toInt());
                it->setData(0, Qt::UserRole + 2, fileMode ? c.value(QLatin1String("current")).toBool() : i == 0);
                it->setData(0, Qt::UserRole + 3, c.value(QLatin1String("action")).toString());
                it->setToolTip(1, c.value(QLatin1String("message")).toString());
                m_hist->addTopLevelItem(it);
            }
            for (int k = 0; k < 4; ++k) if (k != 1) m_hist->resizeColumnToContents(k);
            if (a.isEmpty()) m_histDiff->setHtml(QLatin1String("<p><i>No commits yet.</i></p>"));
            updateHistButtons();
        });
    }

    QTreeWidgetItem *histItem() const { const QList<QTreeWidgetItem *> s = m_hist->selectedItems(); return s.isEmpty() ? 0 : s.first(); }

    bool readOnly() const { return m_repoAccess.value(repo()) == QLatin1String("read"); }

    // read-only repositories: no Push / Revert / Roll back / Restore (the server refuses them anyway)
    void applyAccess() {
        const QString a = m_repoAccess.value(repo());
        const bool ro = a == QLatin1String("read");
        if (ro) { m_accessLabel->setText(QLatin1String("read only")); m_accessLabel->setStyleSheet(QLatin1String("color:#966e14;font-weight:bold")); }
        else if (a == QLatin1String("write")) { m_accessLabel->setText(QLatin1String("shared: read + write")); m_accessLabel->setStyleSheet(QLatin1String("color:#2e7d32")); }
        else { m_accessLabel->clear(); m_accessLabel->setStyleSheet(QString()); }
        m_accessLabel->setVisible(!m_accessLabel->text().isEmpty());
        m_btnPush->setEnabled(!ro && m_btnTest->isEnabled());
        m_btnPush->setToolTip(ro ? QLatin1String("Read-only access: you can pull this repository but not push to it")
                                 : QLatin1String("Send the ticked files to the server as one commit (Ctrl+Enter in the message box)"));
        updateHistButtons();
    }

    void updateHistButtons() {
        const QTreeWidgetItem *it = histItem();
        const bool idle = m_api->pending() == 0;
        const bool canChange = idle && !readOnly();      // read-only repos: no revert / roll back / restore
        const bool fileMode = !m_histPath.isEmpty();
        m_btnHistRevert->setEnabled(canChange && it);
        m_btnHistWeb->setEnabled(idle && it);
        m_btnHistZip->setEnabled(idle && it);
        m_btnRollback->setEnabled(canChange && it && !fileMode && !it->data(0, Qt::UserRole + 2).toBool());
        m_btnRollback->setVisible(!fileMode);
        m_btnRestore->setVisible(fileMode);
        m_btnRestore->setEnabled(canChange && it && fileMode && !it->data(0, Qt::UserRole + 2).toBool()
                                 && it->data(0, Qt::UserRole + 3).toString() != QLatin1String("delete"));
    }

    void histSelected() {
        updateHistButtons();
        const QTreeWidgetItem *it = histItem();
        if (!it) return;
        const QString hash = it->data(0, Qt::UserRole).toString();
        m_api->getJson(P({kv("a", QLatin1String("commit")), kv("repo", repo()), kv("hash", hash)}),
            [this, hash](bool ok, const QJsonDocument &doc, const QByteArray &raw) {
            const QTreeWidgetItem *cur = histItem();
            if (!cur || cur->data(0, Qt::UserRole).toString() != hash) return;     // selection moved on
            if (!ok || !doc.object().value(QLatin1String("ok")).toBool()) { logErr(doc, raw); return; }
            const QJsonObject c = doc.object().value(QLatin1String("commit")).toObject();
            QString h = QString(QLatin1String("<p><b>%1</b> &nbsp; %2 &nbsp; %3</p><p>%4</p>"))
                        .arg(c.value(QLatin1String("hash")).toString().left(10),
                             c.value(QLatin1String("author")).toString().toHtmlEscaped(),
                             QDateTime::fromSecsSinceEpoch(c.value(QLatin1String("time")).toVariant().toLongLong()).toString(QLatin1String("yyyy-MM-dd HH:mm")),
                             c.value(QLatin1String("message")).toString().toHtmlEscaped().replace(QLatin1Char('\n'), QLatin1String("<br>")));
            const QJsonArray fl = doc.object().value(QLatin1String("files")).toArray();
            int budget = 8000;
            for (int i = 0; i < fl.size(); ++i) {
                const QJsonObject f = fl[i].toObject();
                const QString path = f.value(QLatin1String("path")).toString();
                const QString act = f.value(QLatin1String("action")).toString();
                h += QLatin1String("<hr><p><b>") + path.toHtmlEscaped() + QLatin1String("</b> &nbsp; <i>") + act + QLatin1String("</i>")
                   + (!m_histPath.isEmpty() && path == m_histPath ? QLatin1String(" &nbsp; <") : QString()) + QLatin1String("</p>");
                if (f.value(QLatin1String("binary")).toBool()) h += QLatin1String("<p><i>Binary file.</i></p>");
                else if (f.value(QLatin1String("large")).toBool())
                    h += QString(QLatin1String("<p><i>Large file (%1 MB), not shown.</i></p>")).arg(f.value(QLatin1String("size")).toDouble() / 1048576.0, 0, 'f', 1);
                else if (!f.value(QLatin1String("diff")).toString().isEmpty())
                    h += hunksHtml(parseUnifiedDiff(f.value(QLatin1String("diff")).toString().toUtf8()), &budget);
                else if (f.contains(QLatin1String("text")))
                    h += contentHtml(QByteArray(), f.value(QLatin1String("text")).toString().toUtf8(), &budget);
                else if (act == QLatin1String("delete")) h += QLatin1String("<p><i>Deleted.</i></p>");
            }
            m_histDiff->setHtml(h);
        });
    }

    QUrl commitWebUrl(const QString &hash) const {
        QUrl u(m_server->text().trimmed());
        QUrlQuery q;
        q.addQueryItem(QLatin1String("r"), QLatin1String("repo"));
        q.addQueryItem(QLatin1String("name"), repo());
        q.addQueryItem(QLatin1String("at"), hash);
        u.setQuery(q);
        return u;
    }

    void openCommitOnWeb() {
        const QTreeWidgetItem *it = histItem();
        if (it) QDesktopServices::openUrl(commitWebUrl(it->data(0, Qt::UserRole).toString()));
    }

    void saveCommitZip(const QString &givenPath) {
        const QTreeWidgetItem *it = histItem();
        configureApi();
        QString why;
        if (!it || !m_api->ready(&why)) { if (!why.isEmpty()) log(why); return; }
        const QString hash = it->data(0, Qt::UserRole).toString();
        QString fn = givenPath;
        if (fn.isEmpty())
            fn = QFileDialog::getSaveFileName(this, QLatin1String("Save files at this commit"),
                     QDir::homePath() + QLatin1Char('/') + repo().section(QLatin1Char('/'), 1) + QLatin1Char('-') + hash.left(8) + QLatin1String(".zip"),
                     QLatin1String("ZIP files (*.zip)"));
        if (fn.isEmpty()) return;
        log(QLatin1String("Downloading the files at ") + hash.left(8) + QLatin1String("..."));
        m_api->getRaw(P({kv("a", QLatin1String("archive")), kv("repo", repo()), kv("at", hash)}),
            [this, fn, hash](bool ok, const QByteArray &data, const QByteArray &) {
            if (!ok || !data.startsWith("PK")) { log(QLatin1String("ERROR: download failed: ") + QString::fromUtf8(data.left(200))); return; }
            if (writeFile(fn, data)) log(QString(QLatin1String("Saved %1 (%2 KB): the files as they were at commit %3.")).arg(fn).arg(data.size() / 1024).arg(hash.left(8)));
            else log(QLatin1String("ERROR: can't write ") + fn);
        });
    }

    void serverAction(const QString &what) {
        const QTreeWidgetItem *it = histItem();
        if (!it || !ready()) return;
        const QString hash = it->data(0, Qt::UserRole).toString();
        QString question;
        QJsonObject body;
        body[QLatin1String("repo")] = repo();
        if (what == QLatin1String("revert")) {
            question = QString(QLatin1String("Undo the changes made by commit %1 (\"%2\")?\n\nThis is saved on the server as a new commit, so it can be undone too."))
                       .arg(hash.left(8), it->text(1));
            body[QLatin1String("commit")] = hash;
        } else if (what == QLatin1String("rollback")) {
            question = QString(QLatin1String("Put EVERY file back the way it was after commit %1 (\"%2\")?\n\n"
                                             "Saved as a new commit; the later commits stay in History and can be restored."))
                       .arg(hash.left(8), it->text(1));
            body[QLatin1String("commit")] = hash;
        } else {
            question = QString(QLatin1String("Make the version of %1 from commit %2 the current one?\n\nSaved as a new commit."))
                       .arg(m_histPath, hash.left(8));
            body[QLatin1String("version_id")] = it->data(0, Qt::UserRole + 1).toInt();
        }
        if (QMessageBox::question(this, QLatin1String("CodeVault"), question) != QMessageBox::Yes) return;
        m_api->postJson(what, body, [this, what](bool ok, const QJsonDocument &doc, const QByteArray &raw) {
            const QJsonObject o = doc.object();
            if (!ok || !o.value(QLatin1String("ok")).toBool()) {
                const QString e = errText(doc, raw);
                log(QLatin1String("ERROR: ") + e);
                if (o.contains(QLatin1String("conflicts")))
                    QMessageBox::warning(this, QLatin1String("Can't revert automatically"),
                        QLatin1String("These files changed again later in the same lines:\n\n  ")
                        + o.value(QLatin1String("conflicts")).toVariant().toStringList().join(QLatin1String("\n  "))
                        + QLatin1String("\n\nUse File history -> Restore this version for them, or Roll back to here."));
                return;
            }
            if (o.value(QLatin1String("commit")).isNull()) { log(QLatin1String("Nothing to do: ") + o.value(QLatin1String("message")).toString() + QLatin1String(".")); return; }
            log(QString(QLatin1String("%1 done on the server: commit %2."))
                .arg(what == QLatin1String("revert") ? QLatin1String("Revert") : what == QLatin1String("rollback") ? QLatin1String("Roll back") : QLatin1String("Restore"))
                .arg(o.value(QLatin1String("commit")).toString().left(10)));
            auto reload = [this]() { loadHistory(); };
            if (!dir().isEmpty() && !loadState().value(QLatin1String("base")).toString().isEmpty()) {
                log(QLatin1String("Pulling it into your folder..."));
                doPull(reload);
            } else reload();
        });
    }

    /* ---------- members ---------- */
    Api *m_api;
    QLineEdit *m_server, *m_user, *m_key, *m_dir, *m_msg;
    QComboBox *m_repo;
    QLabel *m_accessLabel;
    QMap<QString, QString> m_repoAccess;      // repo -> owner / admin / write / read (from the server list)
    QPushButton *m_btnTest, *m_btnRepos, *m_btnNewRepo, *m_btnScan, *m_btnPull, *m_btnPush, *m_btnRevert, *m_btnPatch;
    QPushButton *m_btnHistAll, *m_btnHistRefresh, *m_btnHistRevert, *m_btnRollback, *m_btnRestore, *m_btnHistWeb, *m_btnHistZip;
    QCheckBox *m_hideSynced;
    QLabel *m_summary, *m_diffTitle, *m_histTitle, *m_busyLabel;
    QTabWidget *m_tabs;
    QSplitter *m_splitMain, *m_splitChanges, *m_splitHist;
    QTreeWidget *m_tree, *m_hist;
    QTextBrowser *m_diff, *m_histDiff;
    QPlainTextEdit *m_log;
    QList<QWidget *> m_actionWidgets;
    QHash<QString, QString> m_states;
    QSet<QString> m_unticked;
    QStringList m_lastSkipped;
    QDateTime m_lastScan;
    QString m_histPath, m_histLoadedFor, m_trashStamp;
    bool m_filling = false;
    qint64 m_maxFile = DEFAULT_MAX_FILE, m_inline = DEFAULT_INLINE;
    QVector<Item> m_items;
    PullRun m_pull;
};

/* =============================== main ===================================== */

int main(int argc, char **argv)
{
    QApplication app(argc, argv);
    QApplication::setOrganizationName(QLatin1String("CodeVault"));
    QApplication::setApplicationName(QLatin1String("VaultSync"));
    MainWindow w;
    w.show();
    return app.exec();
}
