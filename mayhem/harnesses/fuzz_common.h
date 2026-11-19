// Shared plumbing for the IMSProg / IMSProg_editor harnesses.
//
// Both apps read their untrusted files from MainWindow slots that ask for the path with
// QFileDialog::getOpenFileName/getSaveFileName and report errors with QMessageBox. The harnesses
// run the real windows under Qt's "offscreen" platform and answer those dialogs the way a user
// would: an application-wide event filter sees each dialog being shown and, from inside the
// dialog's own modal loop (queued call), picks the fuzz file and accepts (QFileDialog) or presses
// the default button (QMessageBox). No timers are involved: the answer is posted as soon as the
// dialog becomes visible.
#pragma once

#include <QApplication>
#include <QByteArray>
#include <QDir>
#include <QEvent>
#include <QFile>
#include <QFileDialog>
#include <QMessageBox>
#include <QMetaObject>
#include <QObject>
#include <QString>

#include <cstdint>
#include <cstdlib>
#include <unistd.h>

class DialogAnswerer : public QObject {
public:
    QString file;          // path the next file dialog selects
    int messageBoxes = 0;  // QMessageBox instances answered since the last reset()

    void reset(const QString &path) { file = path; messageBoxes = 0; }

protected:
    bool eventFilter(QObject *obj, QEvent *ev) override {
        if (ev->type() != QEvent::Show) return false;
        if (QFileDialog *fd = qobject_cast<QFileDialog *>(obj)) {
            fd->selectFile(file);
            QMetaObject::invokeMethod(fd, "accept", Qt::QueuedConnection);  // public slot via QDialog
        } else if (QMessageBox *mb = qobject_cast<QMessageBox *>(obj)) {
            messageBoxes++;
            QMetaObject::invokeMethod(mb, [mb] { mb->done(QMessageBox::Ok); }, Qt::QueuedConnection);
        }
        return false;
    }
};

// Scratch directory for this process: a fresh mkdtemp() dir under $TMPDIR (or /tmp), unique even
// when several fuzzer processes share /tmp from different PID namespaces. Both apps resolve their
// per-user data (chip database, config.ini) through QStandardPaths, so XDG_DATA_HOME and
// XDG_CONFIG_HOME are pointed here too: nothing outside the scratch dir is read or written.
static QString fuzzScratchDir() {
    const char *t = getenv("TMPDIR");
    QByteArray tmpl = QDir(QString::fromLocal8Bit(t && *t ? t : "/tmp"))
                          .filePath(QStringLiteral("imsprog-fuzz-XXXXXX")).toLocal8Bit();
    if (!mkdtemp(tmpl.data())) abort();
    return QString::fromLocal8Bit(tmpl);
}

// IMSProg.Dat is an array of fixed 0x44-byte chip records: the only writer, the editor's
// File > Save (IMSProg_editor/ezp_chip_editor.cpp, on_actionSave_triggered: toSave.resize(0x44 *
// (rowCount + 1))), always emits whole records, and both readers (programmer progInit, editor
// on_actionOpen_triggered) index data[recNo * 0x44 + off] for a whole record per step. A file that
// is not a whole number of records is outside that format, so the .Dat targets reject it (-1). The
// readers' missing length check on a truncated last record is a real upstream bug, recorded in
// mayhem/imsprog-dat/known-findings/truncated-record-oob-read/.
static bool datWholeRecords(size_t size) { return size % 0x44 == 0; }

static bool writeFile(const QString &path, const uint8_t *data, size_t size) {
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) abort();
    if (size && f.write(reinterpret_cast<const char *>(data), qint64(size)) != qint64(size)) abort();
    f.close();
    return true;
}

// Create the QApplication the way the apps' main() does (application name "imsprog"), but on the
// offscreen platform with Qt's own (non-native) dialogs so the event filter above can answer them.
static QApplication *fuzzMakeApp(const QString &scratch, DialogAnswerer *answerer) {
    qputenv("QT_QPA_PLATFORM", "offscreen");
    qputenv("XDG_DATA_HOME", QDir(scratch).filePath("data").toLocal8Bit());
    qputenv("XDG_CONFIG_HOME", QDir(scratch).filePath("config").toLocal8Bit());
    qputenv("XDG_RUNTIME_DIR", QDir(scratch).filePath("run").toLocal8Bit());
    qputenv("XDG_CACHE_HOME", QDir(scratch).filePath("cache").toLocal8Bit());
    QDir().mkpath(QDir(scratch).filePath("run"));
    QFile::setPermissions(QDir(scratch).filePath("run"),
                          QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
    qputenv("QT_LOGGING_RULES", "*.debug=false;qt.qpa.*=false");
    QCoreApplication::setApplicationName("imsprog");
    QCoreApplication::setAttribute(Qt::AA_DontUseNativeDialogs);
    static int qargc = 1;
    static char arg0[] = "imsprog";
    static char *qargv[] = {arg0, nullptr};
    QApplication *app = new QApplication(qargc, qargv);
    app->installEventFilter(answerer);
    return app;
}

// Delete a window and flush the deferred deletions it queued, so nothing it owned survives into
// the next input.
static void fuzzDestroy(QObject *w) {
    delete w;
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
}
