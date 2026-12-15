/* ============================================================================
   VaultSync — single-file Qt 5.12 desktop client for the CodeVault server
   ----------------------------------------------------------------------------
   Features
     • clone / pull   : fetches server-generated unified diffs and patches
                        local files (falls back to full-file snapshot)
     • push           : diffs local files against cached server copies and
                        sends a diff bundle; binary/large/non-UTF8 files are
                        sent as full base64 content
     • status scan    : shows synced / modified / new / deleted per file
     • settings       : server URL, username, API key, repo, local folder
                        (stored via QSettings); sync state lives in
                        <folder>/.vault/ (state.json + cache/)

   Build — pick one:
     1) qmake (.pro):
            QT += core gui widgets network
            CONFIG += c++11
            TARGET = vaultsync
            SOURCES += vaultsync.cpp
        then:  qmake && make
     2) Linux direct:
            g++ -fPIC -std=c++11 vaultsync.cpp -o vaultsync \
                $(pkg-config --cflags --libs Qt5Widgets Qt5Network)
     3) Windows: open the .pro in Qt Creator (Qt 5.12 kit).

   Server conventions implemented here (must not drift from vault.php):
     • sha = sha256 hex of raw bytes
     • diff lines = content.split('\n'), KEEP trailing empty element
   ========================================================================== */

#include <QApplication>
#include <QBrush>
#include <QByteArray>
#include <QColor>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QHash>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMainWindow>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QSettings>
#include <QTreeWidget>
#include <QUrl>
#include <QUrlQuery>
#include <QVBoxLayout>
#include <QVector>
#include <algorithm>
#include <functional>

static const qint64 MAX_FILE = 4 * 1024 * 1024; // server limit per file

/* ============================ helpers ==================================== */

static QByteArray sha256hex(const QByteArray &d)
{ return QCryptographicHash::hash(d, QCryptographicHash::Sha256).toHex(); }

static bool looksBinary(const QByteArray &d)
{
    const int n = qMin(d.size(), 8192);
    for (int i = 0; i < n; ++i) if (d.at(i) == '\0') return true;
    return false;
}

/* ===================== unified diff engine ================================
   Mirrors vault.php exactly: LCS line diff, 3-line context hunks,
   "@@ -os,oc +ns,nc @@" headers, tolerant parser, bottom-up patching.
=========================================================================== */

struct DiffOp { char type; QByteArray line; };   // ' ' context, '-' remove, '+' add

struct Hunk {
    int oldStart, oldCount, newStart, newCount;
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
    const int n = a.size(), m = b.size();
    QVector<DiffOp> ops;
    if (qint64(n) * m > 4000000) {                 // too big for LCS: naive replace
        for (int i = 0; i < n; ++i) { DiffOp o; o.type = '-'; o.line = a[i]; ops.append(o); }
        for (int j = 0; j < m; ++j) { DiffOp o; o.type = '+'; o.line = b[j]; ops.append(o); }
        return ops;
    }
    QVector<int> dp((n + 1) * (m + 1), 0);
    const int W = m + 1;
    for (int i = n - 1; i >= 0; --i) {
        for (int j = m - 1; j >= 0; --j) {
            dp[i * W + j] = (a[i] == b[j]) ? dp[(i + 1) * W + j + 1] + 1
                                           : qMax(dp[(i + 1) * W + j], dp[i * W + j + 1]);
        }
    }
    int i = 0, j = 0;
    while (i < n && j < m) {
        DiffOp o;
        if (a[i] == b[j])                            { o.type = ' '; o.line = a[i]; ++i; ++j; }
        else if (dp[(i + 1) * W + j] >= dp[i * W + j + 1]) { o.type = '-'; o.line = a[i]; ++i; }
        else                                         { o.type = '+'; o.line = b[j]; ++j; }
        ops.append(o);
    }
    while (i < n) { DiffOp o; o.type = '-'; o.line = a[i]; ops.append(o); ++i; }
    while (j < m) { DiffOp o; o.type = '+'; o.line = b[j]; ops.append(o); ++j; }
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

static bool applyUnifiedDiff(const QByteArray &original, QVector<Hunk> hunks, QByteArray *out, QString *err)
{
    const QList<QByteArray> orig = diffSplit(original);
    std::sort(hunks.begin(), hunks.end(), [](const Hunk &a, const Hunk &b) {
        const int pa = (a.oldCount == 0) ? a.oldStart : a.oldStart - 1;
        const int pb = (b.oldCount == 0) ? b.oldStart : b.oldStart - 1;
        return pb < pa;                             // bottom-up keeps indexes valid
    });
    QList<QByteArray> res = orig;
    for (int i = 0; i < hunks.size(); ++i) {
        const Hunk &h = hunks[i];
        const int start = (h.oldCount == 0) ? h.oldStart : h.oldStart - 1;
        int pos = start;
        QList<QByteArray> seg;
        for (int k = 0; k < h.lines.size(); ++k) {
            const DiffOp &l = h.lines[k];
            if (l.type == '+') { seg.append(l.line); continue; }
            if (pos >= orig.size() || orig[pos] != l.line) {
                if (err) *err = QString("context mismatch at line %1").arg(pos + 1);
                return false;
            }
            if (l.type == ' ') seg.append(l.line);
            ++pos;
        }
        for (int k = 0; k < pos - start; ++k) res.removeAt(start);
        int idx = start;
        for (int k = 0; k < seg.size(); ++k) res.insert(idx++, seg[k]);
    }
    *out = joinLines(res);
    return true;
}

/* ============================== API ======================================= */

class Api : public QObject {
public:
    typedef std::function<void(bool ok, const QJsonDocument &doc, const QByteArray &raw)> JsonCb;
    typedef std::function<void(bool ok, const QByteArray &data, const QByteArray &sha)> FileCb;

    explicit Api(QObject *parent = 0) : QObject(parent), m_nam(new QNetworkAccessManager(this)) {}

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
        hookJson(m_nam->get(makeReq(u)), cb);
    }

    void postJson(const QString &action, const QJsonObject &body, JsonCb cb) {
        QUrl u(m_server);
        QUrlQuery qq; qq.addQueryItem(QLatin1String("a"), action); u.setQuery(qq);
        hookJson(m_nam->post(makeReq(u), QJsonDocument(body).toJson(QJsonDocument::Compact)), cb);
    }

    void getFile(const QString &repo, const QString &path, FileCb cb) {
        QUrl u(m_server);
        QUrlQuery qq;
        qq.addQueryItem(QLatin1String("a"), QLatin1String("file"));
        qq.addQueryItem(QLatin1String("repo"), repo);
        qq.addQueryItem(QLatin1String("path"), path);
        u.setQuery(qq);
        QNetworkReply *rep = m_nam->get(makeReq(u));
        connect(rep, &QNetworkReply::finished, this, [rep, cb]() {
            const bool ok = rep->error() == QNetworkReply::NoError;
            const QByteArray data = rep->readAll();
            const QByteArray sha = rep->rawHeader("X-File-SHA256");
            cb(ok, data, sha);
            rep->deleteLater();
        });
    }

private:
    QNetworkRequest makeReq(const QUrl &u) {
        QNetworkRequest r(u);
        r.setRawHeader("X-User", m_user.toUtf8());
        r.setRawHeader("X-API-Key", m_key.toUtf8());
        r.setHeader(QNetworkRequest::ContentTypeHeader, QLatin1String("application/json"));
        r.setAttribute(QNetworkRequest::FollowRedirectsAttribute, true);
        return r;
    }
    void hookJson(QNetworkReply *rep, JsonCb cb) {
        connect(rep, &QNetworkReply::finished, this, [rep, cb]() {
            const QByteArray data = rep->readAll();
            const bool ok = rep->error() == QNetworkReply::NoError;
            QJsonParseError pe;
            QJsonDocument doc = QJsonDocument::fromJson(data, &pe);
            if (pe.error != QJsonParseError::NoError) doc = QJsonDocument();
            cb(ok, doc, data);
            rep->deleteLater();
        });
    }

    QNetworkAccessManager *m_nam;
    QString m_server, m_user, m_key;
};

/* =========================== MainWindow =================================== */

class MainWindow : public QMainWindow {
public:
    MainWindow() : m_api(new Api(this)) {
        setWindowTitle(QLatin1String("VaultSync — CodeVault client"));
        resize(940, 700);

        QWidget *cw = new QWidget(this);
        setCentralWidget(cw);
        QVBoxLayout *v = new QVBoxLayout(cw);

        QGridLayout *g = new QGridLayout();
        m_server = new QLineEdit(); m_server->setPlaceholderText(QLatin1String("http://localhost:8080/vault.php"));
        m_user   = new QLineEdit();
        m_key    = new QLineEdit(); m_key->setEchoMode(QLineEdit::Password);
        m_repo   = new QLineEdit(); m_repo->setPlaceholderText(QLatin1String("username/reponame"));
        m_dir    = new QLineEdit();
        QPushButton *browse = new QPushButton(QLatin1String("Browse…"));
        QPushButton *save   = new QPushButton(QLatin1String("Save settings"));
        g->addWidget(new QLabel(QLatin1String("Server URL")), 0, 0);
        g->addWidget(m_server, 0, 1);
        g->addWidget(new QLabel(QLatin1String("Username")), 0, 2);
        g->addWidget(m_user, 0, 3);
        g->addWidget(new QLabel(QLatin1String("API key")), 1, 0);
        g->addWidget(m_key, 1, 1);
        g->addWidget(new QLabel(QLatin1String("Repository")), 1, 2);
        g->addWidget(m_repo, 1, 3);
        g->addWidget(new QLabel(QLatin1String("Local folder")), 2, 0);
        QHBoxLayout *dh = new QHBoxLayout();
        dh->addWidget(m_dir); dh->addWidget(browse); dh->addWidget(save);
        g->addLayout(dh, 2, 1, 1, 3);
        v->addLayout(g);

        QHBoxLayout *btns = new QHBoxLayout();
        m_btnTest = new QPushButton(QLatin1String("Test connection"));
        m_btnScan = new QPushButton(QLatin1String("Status"));
        m_btnPull = new QPushButton(QLatin1String("Pull / Clone"));
        m_msg     = new QLineEdit(); m_msg->setPlaceholderText(QLatin1String("Commit message…"));
        m_btnPush = new QPushButton(QLatin1String("Push"));
        btns->addWidget(m_btnTest);
        btns->addWidget(m_btnScan);
        btns->addWidget(m_btnPull);
        btns->addWidget(m_msg, 1);
        btns->addWidget(m_btnPush);
        v->addLayout(btns);

        m_tree = new QTreeWidget();
        m_tree->setHeaderLabels(QStringList() << QLatin1String("Path") << QLatin1String("State") << QLatin1String("Size"));
        m_tree->setRootIsDecorated(false);
        m_tree->setSortingEnabled(true);
        m_tree->header()->setSectionResizeMode(0, QHeaderView::Stretch);
        v->addWidget(m_tree, 2);

        m_log = new QPlainTextEdit();
        m_log->setReadOnly(true);
        m_log->setMaximumBlockCount(2000);
        v->addWidget(m_log, 1);

        connect(browse, &QPushButton::clicked, this, [this]() {
            const QString d = QFileDialog::getExistingDirectory(this, QLatin1String("Choose project folder"), m_dir->text());
            if (!d.isEmpty()) m_dir->setText(d);
        });
        connect(save,    &QPushButton::clicked, this, &MainWindow::saveSettings);
        connect(m_btnTest, &QPushButton::clicked, this, &MainWindow::doTest);
        connect(m_btnScan, &QPushButton::clicked, this, &MainWindow::doScan);
        connect(m_btnPull, &QPushButton::clicked, this, &MainWindow::doPull);
        connect(m_btnPush, &QPushButton::clicked, this, &MainWindow::doPush);

        QSettings s(QLatin1String("CodeVault"), QLatin1String("VaultSync"));
        m_server->setText(s.value(QLatin1String("server")).toString());
        m_user->setText(s.value(QLatin1String("user")).toString());
        m_key->setText(s.value(QLatin1String("key")).toString());
        m_repo->setText(s.value(QLatin1String("repo")).toString());
        m_dir->setText(s.value(QLatin1String("dir")).toString());

        log(QLatin1String("VaultSync ready. Fill settings → Save → Test connection → Pull/Clone or Push."));
    }

private:
    struct Item {
        QString path, action;
        QByteArray content, oldContent;
        QString oldSha, newSha;
        bool needFetch = false;
        bool haveOld   = false;
        bool forceFull = false;
    };

    /* ---------- small helpers ---------- */

    void log(const QString &s)
    { m_log->appendPlainText(QLatin1String("[") + QDateTime::currentDateTime().toString(QLatin1String("HH:mm:ss")) + QLatin1String("] ") + s); }

    void logErr(const QJsonDocument &doc, const QByteArray &raw) {
        QString msg;
        if (!doc.isNull() && doc.object().contains(QLatin1String("error")))
            msg = doc.object().value(QLatin1String("error")).toString();
        else msg = QString::fromUtf8(raw.left(300));
        if (msg.isEmpty()) msg = QLatin1String("request failed (network/SSL?)");
        log(QLatin1String("ERROR: ") + msg);
        if (msg.contains(QLatin1String("mismatch")) || msg.contains(QLatin1String("re-pull")))
            log(QLatin1String("Tip: click Pull / Clone first, then push again."));
    }

    QString dir()  const { return m_dir->text().trimmed(); }
    QString repo() const { return m_repo->text().trimmed(); }
    QString vaultDir()   const { return dir() + QLatin1String("/.vault"); }
    QString statePath()  const { return vaultDir() + QLatin1String("/state.json"); }
    QString cacheFile(const QString &rel) const { return vaultDir() + QLatin1String("/cache/") + rel; }

    void configureApi() { m_api->configure(m_server->text(), m_user->text(), m_key->text()); }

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
        if (!readFile(statePath(), &d)) return QJsonObject();
        const QJsonDocument doc = QJsonDocument::fromJson(d);
        return doc.isObject() ? doc.object() : QJsonObject();
    }

    void saveState(const QString &base, const QJsonObject &files) {
        QJsonObject o;
        o[QLatin1String("base")]  = base;
        o[QLatin1String("repo")]  = repo();
        o[QLatin1String("files")] = files;
        QDir().mkpath(vaultDir());
        writeFile(statePath(), QJsonDocument(o).toJson(QJsonDocument::Indented));
    }

    void walkRec(const QString &root, const QString &rel, QHash<QString, QByteArray> *files) {
        QDir d(rel.isEmpty() ? root : root + QLatin1Char('/') + rel);
        const QFileInfoList ents = d.entryInfoList(QDir::Files | QDir::Dirs | QDir::NoDotAndDotDot | QDir::Hidden, QDir::Name);
        for (int i = 0; i < ents.size(); ++i) {
            const QFileInfo &fi = ents[i];
            const QString rp = rel.isEmpty() ? fi.fileName() : rel + QLatin1Char('/') + fi.fileName();
            if (fi.isDir()) {
                if (fi.fileName() == QLatin1String(".vault") || fi.fileName() == QLatin1String(".git")) continue;
                walkRec(root, rp, files);
            } else {
                if (fi.size() > MAX_FILE) {
                    log(QString(QLatin1String("skipping %1 (bigger than %2 MB)")).arg(rp).arg(MAX_FILE / (1024 * 1024)));
                    continue;
                }
                QByteArray c;
                if (readFile(fi.absoluteFilePath(), &c)) files->insert(rp, c);
            }
        }
    }

    void walkLocal(QHash<QString, QByteArray> *files) { walkRec(dir(), QLatin1String(""), files); }

    void addRow(const QString &path, const QString &state, qint64 size) {
        QTreeWidgetItem *it = new QTreeWidgetItem(QStringList() << path << state
            << (size > 0 ? QString::number(size) : QString()));
        if (state.startsWith(QLatin1String("modified"))) it->setForeground(1, QBrush(QColor(210, 153, 34)));
        else if (state.startsWith(QLatin1String("new"))) it->setForeground(1, QBrush(QColor(63, 185, 80)));
        else if (state.startsWith(QLatin1String("deleted"))) it->setForeground(1, QBrush(QColor(248, 81, 73)));
        m_tree->addTopLevelItem(it);
    }

    bool verifySha(const QByteArray &data, const QJsonObject &c, const QString &path) {
        if (c.contains(QLatin1String("new_sha"))
            && QString::fromLatin1(sha256hex(data)) != c.value(QLatin1String("new_sha")).toString()) {
            log(QLatin1String("sha verification FAILED for ") + path + QLatin1String(" — skipped"));
            return false;
        }
        return true;
    }

    /* ---------- actions ---------- */

    void saveSettings() {
        QSettings s(QLatin1String("CodeVault"), QLatin1String("VaultSync"));
        s.setValue(QLatin1String("server"), m_server->text());
        s.setValue(QLatin1String("user"),   m_user->text());
        s.setValue(QLatin1String("key"),    m_key->text());
        s.setValue(QLatin1String("repo"),   m_repo->text());
        s.setValue(QLatin1String("dir"),    m_dir->text());
        configureApi();
        log(QLatin1String("Settings saved."));
    }

    void doTest() {
        configureApi();
        QString why;
        if (!m_api->ready(&why)) { log(why); return; }
        log(QLatin1String("Contacting server…"));
        m_api->getJson(QVector<QPair<QString, QString> >() << qMakePair(QString(QLatin1String("a")), QString(QLatin1String("hello"))),
            [this](bool ok, const QJsonDocument &doc, const QByteArray &raw) {
            if (!ok) { logErr(doc, raw); return; }
            const QJsonObject o = doc.object();
            if (o.value(QLatin1String("auth")).isObject())
                log(QLatin1String("Connected. Authenticated as: ") + o.value(QLatin1String("auth")).toObject().value(QLatin1String("username")).toString());
            else
                log(QLatin1String("Server reachable but AUTH FAILED — check username / API key."));
        });
    }

    void doScan() {
        m_tree->clear();
        if (dir().isEmpty() || !QDir(dir()).exists()) { log(QLatin1String("Choose a local folder first.")); return; }
        const QJsonObject st = loadState();
        const QJsonObject stFiles = st.value(QLatin1String("files")).toObject();
        QHash<QString, QByteArray> local;
        walkLocal(&local);
        const QStringList paths = local.keys();
        for (int i = 0; i < paths.size(); ++i) {
            const QString &p = paths[i];
            const QByteArray c = local.value(p);
            QString state;
            if (!stFiles.contains(p)) state = QLatin1String("new (untracked)");
            else if (stFiles.value(p).toString() != QString::fromLatin1(sha256hex(c))) state = QLatin1String("modified");
            else state = QLatin1String("synced");
            addRow(p, state, c.size());
        }
        for (QJsonObject::const_iterator it = stFiles.begin(); it != stFiles.end(); ++it)
            if (!local.contains(it.key())) addRow(it.key(), QLatin1String("deleted locally"), 0);
        m_tree->sortByColumn(0, Qt::AscendingOrder);
        log(QString(QLatin1String("Scan: %1 local file(s), base %2.")).arg(local.size())
            .arg(st.value(QLatin1String("base")).toString().left(10)));
    }

    void doPull() {
        configureApi();
        QString why;
        if (!m_api->ready(&why) || !requireRepo()) return;
        if (!ensureDir()) return;
        log(QLatin1String("Fetching manifest…"));
        m_api->getJson(QVector<QPair<QString, QString> >()
                << qMakePair(QString(QLatin1String("a")), QString(QLatin1String("manifest")))
                << qMakePair(QString(QLatin1String("repo")), repo()),
            [this](bool ok, const QJsonDocument &doc, const QByteArray &raw) {
            if (!ok || !doc.object().value(QLatin1String("ok")).toBool()) { logErr(doc, raw); return; }
            const QJsonObject o = doc.object();
            m_manifest = o.value(QLatin1String("files")).toArray();
            const QString head = o.value(QLatin1String("head")).toString();
            const QString base = loadState().value(QLatin1String("base")).toString();
            if (base.isEmpty())
                log(QLatin1String("No local state — server snapshot will be written (same-named local files get overwritten)."));
            log(QString(QLatin1String("Server head %1, local base %2. Pulling…"))
                .arg(head.left(10).isEmpty() ? QLatin1String("none") : head.left(10),
                     base.isEmpty() ? QLatin1String("none") : base.left(10)));
            m_api->getJson(QVector<QPair<QString, QString> >()
                    << qMakePair(QString(QLatin1String("a")), QString(QLatin1String("pull")))
                    << qMakePair(QString(QLatin1String("repo")), repo())
                    << qMakePair(QString(QLatin1String("base")), base),
                [this](bool ok2, const QJsonDocument &d2, const QByteArray &raw2) {
                if (!ok2 || !d2.object().value(QLatin1String("ok")).toBool()) { logErr(d2, raw2); return; }
                const QJsonObject p = d2.object();
                applyPullChanges(p.value(QLatin1String("changes")).toArray(),
                                p.value(QLatin1String("head")).toString(),
                                p.value(QLatin1String("snapshot")).toBool());
            });
        });
    }

    void applyPullChanges(const QJsonArray &changes, const QString &head, bool snapshot) {
        int applied = 0, problems = 0;
        const QJsonObject stFiles = loadState().value(QLatin1String("files")).toObject();
        for (int i = 0; i < changes.size(); ++i) {
            const QJsonObject c = changes[i].toObject();
            const QString action = c.value(QLatin1String("action")).toString();
            const QString path   = c.value(QLatin1String("path")).toString();
            const QString fp     = dir() + QLatin1Char('/') + path;
            if (action == QLatin1String("create")) {
                const QByteArray data = QByteArray::fromBase64(c.value(QLatin1String("content_b64")).toString().toLatin1());
                if (!verifySha(data, c, path)) { ++problems; continue; }
                if (!writeFile(fp, data)) { log(QLatin1String("write failed: ") + path); ++problems; continue; }
                writeFile(cacheFile(path), data);
                ++applied;
            } else if (action == QLatin1String("modify")) {
                QByteArray local;
                if (!readFile(fp, &local)) {
                    log(QLatin1String("missing local file for modify: ") + path + QLatin1String(" — skipped"));
                    ++problems; continue;
                }
                if (stFiles.contains(path)
                    && QString::fromLatin1(sha256hex(local)) != stFiles.value(path).toString()) {
                    log(QLatin1String("local edits detected in ") + path + QLatin1String(" — skipped (push them first)"));
                    ++problems; continue;
                }
                QByteArray out; QString err;
                if (!applyUnifiedDiff(local, parseUnifiedDiff(c.value(QLatin1String("diff")).toString().toUtf8()), &out, &err)) {
                    log(QLatin1String("patch failed for ") + path + QLatin1String(": ") + err);
                    ++problems; continue;
                }
                if (!verifySha(out, c, path)) { ++problems; continue; }
                writeFile(fp, out);
                writeFile(cacheFile(path), out);
                ++applied;
            } else if (action == QLatin1String("delete")) {
                QFile::remove(fp);
                QFile::remove(cacheFile(path));
                ++applied;
            }
        }
        QJsonObject nf;                               // new state = server manifest
        for (int i = 0; i < m_manifest.size(); ++i) {
            const QJsonObject mf = m_manifest[i].toObject();
            nf.insert(mf.value(QLatin1String("path")).toString(), mf.value(QLatin1String("sha")).toString());
        }
        saveState(head, nf);
        log(QString(QLatin1String("Pull finished%1: %2 change(s) applied%3. Base is now %4."))
            .arg(snapshot ? QLatin1String(" (snapshot)") : QString())
            .arg(applied)
            .arg(problems ? QString(QLatin1String(", %1 problem(s)")).arg(problems) : QString())
            .arg(head.left(10).isEmpty() ? QLatin1String("none") : head.left(10)));
        doScan();
    }

    void doPush() {
        configureApi();
        QString why;
        if (!m_api->ready(&why) || !requireRepo()) return;
        if (!ensureDir()) return;
        QString msg = m_msg->text().trimmed();
        if (msg.isEmpty()) msg = QLatin1String("update from VaultSync");
        log(QLatin1String("Fetching manifest…"));
        m_api->getJson(QVector<QPair<QString, QString> >()
                << qMakePair(QString(QLatin1String("a")), QString(QLatin1String("manifest")))
                << qMakePair(QString(QLatin1String("repo")), repo()),
            [this, msg](bool ok, const QJsonDocument &doc, const QByteArray &raw) {
            if (!ok || !doc.object().value(QLatin1String("ok")).toBool()) { logErr(doc, raw); return; }
            const QJsonObject o = doc.object();
            const QString head = o.value(QLatin1String("head")).toString();   // "" = empty repo
            QHash<QString, QString> serverSha;
            const QJsonArray fl = o.value(QLatin1String("files")).toArray();
            for (int i = 0; i < fl.size(); ++i) {
                const QJsonObject f = fl[i].toObject();
                serverSha.insert(f.value(QLatin1String("path")).toString(), f.value(QLatin1String("sha")).toString());
            }
            QHash<QString, QByteArray> local;
            walkLocal(&local);
            m_items.clear();
            const QStringList paths = local.keys();
            for (int i = 0; i < paths.size(); ++i) {
                const QString p = paths[i];
                const QByteArray c = local.value(p);
                const QString sha = QString::fromLatin1(sha256hex(c));
                if (!serverSha.contains(p)) {
                    Item it; it.path = p; it.action = QLatin1String("create");
                    it.content = c; it.newSha = sha;
                    m_items.append(it);
                } else if (serverSha.value(p) != sha) {
                    Item it; it.path = p; it.action = QLatin1String("modify");
                    it.content = c; it.oldSha = serverSha.value(p); it.newSha = sha;
                    if (looksBinary(c)) it.forceFull = true;      // binary: full content, no diff
                    else it.needFetch = true;                     // text: need old server copy
                    m_items.append(it);
                }
            }
            for (QHash<QString, QString>::const_iterator it = serverSha.begin(); it != serverSha.end(); ++it) {
                if (!local.contains(it.key())) {
                    Item d; d.path = it.key(); d.action = QLatin1String("delete"); d.oldSha = it.value();
                    m_items.append(d);
                }
            }
            if (m_items.isEmpty()) { log(QLatin1String("Nothing to push — local matches server.")); return; }
            int nc = 0, nm = 0, nd = 0;
            for (int i = 0; i < m_items.size(); ++i) {
                if (m_items[i].action == QLatin1String("create")) ++nc;
                else if (m_items[i].action == QLatin1String("modify")) ++nm;
                else ++nd;
            }
            log(QString(QLatin1String("Changes: %1 new, %2 modified, %3 deleted. Preparing push…")).arg(nc).arg(nm).arg(nd));
            resolveOldContents(0, head, msg);
        });
    }

    void resolveOldContents(int i, const QString &head, const QString &msg) {
        while (i < m_items.size() && !m_items[i].needFetch) ++i;
        if (i >= m_items.size()) { sendPush(head, msg); return; }
        Item &it = m_items[i];
        QByteArray cached;
        if (readFile(cacheFile(it.path), &cached) && QString::fromLatin1(sha256hex(cached)) == it.oldSha) {
            it.oldContent = cached;
            it.haveOld = true;
            resolveOldContents(i + 1, head, msg);
            return;
        }
        log(QLatin1String("Fetching server copy of ") + it.path + QLatin1String(" (diff base)…"));
        m_api->getFile(repo(), it.path, [this, i, head, msg](bool ok, const QByteArray &data, const QByteArray &shaHeader) {
            if (!ok) {
                log(QLatin1String("fetch failed for ") + m_items[i].path + QLatin1String(" — sending full content instead"));
                m_items[i].forceFull = true;
            } else {
                if (!shaHeader.isEmpty() && shaHeader != sha256hex(data))
                    log(QLatin1String("warning: fetched sha differs for ") + m_items[i].path);
                m_items[i].oldContent = data;
                m_items[i].haveOld = true;
            }
            resolveOldContents(i + 1, head, msg);
        });
    }

    void sendPush(const QString &head, const QString &msg) {
        QJsonArray files;
        for (int i = 0; i < m_items.size(); ++i) {
            const Item &it = m_items[i];
            QJsonObject f;
            f[QLatin1String("action")] = it.action;
            f[QLatin1String("path")]   = it.path;
            if (it.action == QLatin1String("create")) {
                f[QLatin1String("content_b64")] = QString::fromLatin1(it.content.toBase64());
                f[QLatin1String("new_sha")]     = it.newSha;
            } else if (it.action == QLatin1String("delete")) {
                f[QLatin1String("old_sha")] = it.oldSha;
            } else {                                        // modify
                f[QLatin1String("old_sha")] = it.oldSha;
                f[QLatin1String("new_sha")] = it.newSha;
                bool useDiff = it.haveOld && !it.forceFull && !looksBinary(it.content);
                if (useDiff) {
                    const QByteArray d = makeUnifiedDiff(it.oldContent, it.content, it.path.toUtf8());
                    const QString ds = QString::fromUtf8(d);
                    if (ds.toUtf8() != d) useDiff = false;  // non-UTF8 safety → full content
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
        log(QString(QLatin1String("Pushing %1 change(s)…")).arg(files.size()));
        m_api->postJson(QLatin1String("push"), payload,
            [this](bool ok, const QJsonDocument &doc, const QByteArray &raw) {
            if (!ok || !doc.object().value(QLatin1String("ok")).toBool()) { logErr(doc, raw); return; }
            const QString commit = doc.object().value(QLatin1String("commit")).toString();
            for (int i = 0; i < m_items.size(); ++i) {      // refresh cache
                const Item &it = m_items[i];
                if (it.action == QLatin1String("delete")) QFile::remove(cacheFile(it.path));
                else writeFile(cacheFile(it.path), it.content);
            }
            m_api->getJson(QVector<QPair<QString, QString> >()
                    << qMakePair(QString(QLatin1String("a")), QString(QLatin1String("manifest")))
                    << qMakePair(QString(QLatin1String("repo")), repo()),
                [this, commit](bool ok2, const QJsonDocument &d2, const QByteArray &) {
                if (ok2 && d2.object().value(QLatin1String("ok")).toBool()) {
                    QJsonObject nf;
                    const QJsonArray fl = d2.object().value(QLatin1String("files")).toArray();
                    for (int i = 0; i < fl.size(); ++i) {
                        const QJsonObject fo = fl[i].toObject();
                        nf.insert(fo.value(QLatin1String("path")).toString(), fo.value(QLatin1String("sha")).toString());
                    }
                    saveState(d2.object().value(QLatin1String("head")).toString(), nf);
                }
                log(QLatin1String("Push OK — commit ") + commit.left(10));
                doScan();
            });
        });
    }

    /* ---------- members ---------- */
    Api *m_api;
    QLineEdit *m_server, *m_user, *m_key, *m_repo, *m_dir, *m_msg;
    QPushButton *m_btnTest, *m_btnScan, *m_btnPull, *m_btnPush;
    QTreeWidget *m_tree;
    QPlainTextEdit *m_log;
    QJsonArray m_manifest;
    QVector<Item> m_items;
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