// IMSProg_editor (chip database editor) file-input harness: the real editor MainWindow, driven
// through its menu actions under the offscreen Qt platform. One source, two targets:
//
//   EDITOR_FUZZ_DAT  File > Open an IMSProg.Dat (MainWindow::on_actionOpen_triggered: the editor's
//                    own copy of the 0x44-byte record parser + table model), then the two
//                    serializers that re-encode the parsed table: File > Save (.Dat writer,
//                    on_actionSave_triggered) and File > Export to CSV (all rows,
//                    on_actionExport_to_CSV_2_triggered).
//   EDITOR_FUZZ_CSV  File > Import from CSV (on_actionImport_from_CSV_triggered: header detection,
//                    ';' / ',' field splitting, chip-type check, setData through the delegates) on
//                    top of a small database opened first (the import needs a table to append to),
//                    then the same Save + Export, which re-encode the imported rows.
//
// A fresh MainWindow is built and destroyed for every input (the editor's Open sleeps 2 s when it
// replaces an existing table, which a fresh window never does), so nothing survives between inputs
// except Qt's QFileDialog history under the scratch XDG_CONFIG_HOME (dialogs are always answered
// with an absolute path, so the history does not influence the result).
#include "fuzz_common.h"
#include "ezp_chip_editor.h"

#include <QAction>

#ifndef IMSPROG_DAT_RESOURCE
#define IMSPROG_DAT_RESOURCE ":/imsprog-fuzz/IMSProg.Dat"
#endif

static DialogAnswerer *g_answerer;
static QString g_scratch;
static QString g_baseDat;  // first records of the shipped database (EDITOR_FUZZ_CSV)

static void trigger(MainWindow *w, const char *action) {
    QAction *a = w->findChild<QAction *>(action);
    if (!a) abort();
    a->trigger();
}

static void saveAndExport(MainWindow *w) {
    QString outDat = QDir(g_scratch).filePath("out.Dat");
    QString outCsv = QDir(g_scratch).filePath("out.csv");
    // Never pre-existing, so the save dialog has no overwrite question to ask.
    QFile::remove(outDat);
    QFile::remove(outCsv);
    g_answerer->reset(outDat);
    trigger(w, "actionSave");
    g_answerer->reset(outCsv);
    trigger(w, "actionExport_to_CSV_2");
    QFile::remove(outDat);
    QFile::remove(outCsv);
}

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    g_scratch = fuzzScratchDir();
    g_answerer = new DialogAnswerer;
    fuzzMakeApp(g_scratch, g_answerer);
    // Same properties main.cpp's initPaths() sets, pointed into the scratch dir.
    QString userDir = QDir(g_scratch).filePath("data/imsprog");
    QDir().mkpath(userDir);
    qApp->setProperty("app/translationDirectory", QString());
    qApp->setProperty("app/systemChipDatabaseFile", QString());
    qApp->setProperty("app/userChipDatabaseFile", QDir(userDir).filePath("IMSProg.Dat"));
    QFile db(IMSPROG_DAT_RESOURCE);
    if (!db.open(QIODevice::ReadOnly)) abort();
    QByteArray head = db.readAll().left(4 * 0x44);
    g_baseDat = QDir(g_scratch).filePath("base.Dat");
    writeFile(g_baseDat, reinterpret_cast<const uint8_t *>(head.constData()), size_t(head.size()));
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
#if defined(EDITOR_FUZZ_DAT)
    if (!datWholeRecords(size)) return -1;  // see fuzz_common.h
    QString path = QDir(g_scratch).filePath("input.Dat");
#elif defined(EDITOR_FUZZ_CSV)
    QString path = QDir(g_scratch).filePath("input.csv");
#else
#error "define EDITOR_FUZZ_DAT or EDITOR_FUZZ_CSV"
#endif
    writeFile(path, data, size);
    MainWindow *w = new MainWindow;
#if defined(EDITOR_FUZZ_CSV)
    g_answerer->reset(g_baseDat);
    trigger(w, "actionOpen");
    g_answerer->reset(path);
    trigger(w, "actionImport_from_CSV");
#else
    g_answerer->reset(path);
    trigger(w, "actionOpen");
#endif
    saveAndExport(w);
    fuzzDestroy(w);
    QFile::remove(path);
    return 0;
}
