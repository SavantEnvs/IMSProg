// IMSProg (IMSProg_programmer) file-input harness: the real MainWindow, driven through its menu
// actions under the offscreen Qt platform. One source, three targets (IMSPROG_FUZZ_MODE):
//
//   IMSPROG_FUZZ_HEX    File > Import from Intel HEX  (MainWindow::on_actionImport_from_Intel_HEX_triggered)
//   IMSPROG_FUZZ_IMAGE  File > Open (.bin image)      (MainWindow::on_actionOpen_triggered)
//                       File > Extract from ASUS CAP  (MainWindow::on_actionExtract_from_ASUS_CAP_triggered)
//   IMSPROG_FUZZ_DAT    the chip database IMSProg.Dat parsed at start-up (MainWindow::progInit,
//                       run by the constructor) followed by every chip selection it offers.
//
// HEX/IMAGE: input byte 0 picks the chip selected before the import, the way a user picks it in
// the type/manufacturer/name combo boxes (from the database shipped in the repo); the rest is the
// file. "No chip" (hex-editor only mode) is one of the choices because the two upstream crash fixes
// for the HEX importer (66b6a77c3f, 4b9a09b302) are about exactly that state and about a selected
// chip smaller than the HEX image. IMAGE: bit 0 of byte 0 picks .bin Open vs ASUS .CAP extract.
//
// A fresh MainWindow is built and destroyed for every input, so no state survives between inputs
// except Qt's QFileDialog history under the scratch XDG_CONFIG_HOME (dialogs are always answered with
// an absolute path, so the history does not influence the result).
#include "fuzz_common.h"
#include "mainwindow.h"

#include <QAction>
#include <QComboBox>

#ifndef IMSPROG_DAT_RESOURCE
#define IMSPROG_DAT_RESOURCE ":/imsprog-fuzz/IMSProg.Dat"
#endif

static DialogAnswerer *g_answerer;
static QString g_scratch;
static QString g_userDat;

struct ChipChoice {
    int type;          // comboBox_type index (0 SPI_FLASH, 1 24_EEPROM, ...)
    const char *man;   // comboBox_man text
    const char *name;  // comboBox_name text
};
// Small chips from IMSProg_programmer/database/IMSProg.Dat (keeps chipData small per input).
static const ChipChoice kChips[] = {
    {-1, nullptr, nullptr},             // no chip selected: chipData is the 256-byte editor buffer
    {0, "Boya", "BY25Q05AW"},           // SPI_FLASH, 64 KiB
    {1, "ST", "M24C02"},                // 24_EEPROM, 256 B
    {1, "HOLTEK", "HT24C01"},           // 24_EEPROM, 128 B
};

static void selectChip(MainWindow *w, const ChipChoice &c) {
    if (c.type < 0) return;
    QComboBox *type = w->findChild<QComboBox *>("comboBox_type");
    QComboBox *man = w->findChild<QComboBox *>("comboBox_man");
    QComboBox *name = w->findChild<QComboBox *>("comboBox_name");
    if (!type || !man || !name) abort();
    type->setCurrentIndex(c.type);
    int i = man->findText(c.man);
    if (i < 0) abort();  // the shipped database always has these
    man->setCurrentIndex(i);
    i = name->findText(c.name);
    if (i < 0) abort();
    name->setCurrentIndex(i);
}

static void trigger(MainWindow *w, const char *action) {
    QAction *a = w->findChild<QAction *>(action);
    if (!a) abort();
    a->trigger();
}

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    g_scratch = fuzzScratchDir();
    g_answerer = new DialogAnswerer;
    fuzzMakeApp(g_scratch, g_answerer);
    // Same properties main.cpp's initPaths() sets; the per-user database lives in the scratch dir
    // and the "system" one is the database shipped in the repo (compiled in as a Qt resource).
    QString userDir = QDir(g_scratch).filePath("data/imsprog");
    QDir().mkpath(userDir);
    g_userDat = QDir(userDir).filePath("IMSProg.Dat");
    QFile::remove(g_userDat);
    qApp->setProperty("app/translationDirectory", QString());
    qApp->setProperty("app/systemChipDatabaseFile", QString(IMSPROG_DAT_RESOURCE));
    qApp->setProperty("app/userChipDatabaseFile", g_userDat);
    qApp->setProperty("app/userConfigFile", QDir(userDir).filePath("config.ini"));
    return 0;
}

#if defined(IMSPROG_FUZZ_DAT)
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!datWholeRecords(size)) return -1;  // see fuzz_common.h
    writeFile(g_userDat, data, size);
    g_answerer->reset(QString());
    MainWindow *w = new MainWindow;  // constructor -> progInit() parses the database
    QComboBox *type = w->findChild<QComboBox *>("comboBox_type");
    QComboBox *man = w->findChild<QComboBox *>("comboBox_man");
    QComboBox *name = w->findChild<QComboBox *>("comboBox_name");
    if (!type || !man || !name) abort();
    // Use what was parsed: walk every chip type, manufacturer and chip name the records offer
    // (selecting a name applies the record's size/page/block/VCC/algorithm to the window).
    for (int t = 0; t < type->count(); t++) {
        type->setCurrentIndex(t);
        for (int m = 1; m < man->count() && m < 64; m++) {
            man->setCurrentIndex(m);
            for (int n = 1; n < name->count() && n < 64; n++) name->setCurrentIndex(n);
        }
    }
    fuzzDestroy(w);
    QFile::remove(g_userDat);
    return 0;
}
#else
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return -1;
    const uint8_t sel = data[0];
    const ChipChoice &chip = kChips[(sel >> 1) % (sizeof(kChips) / sizeof(kChips[0]))];
#if defined(IMSPROG_FUZZ_HEX)
    const char *action = "actionImport_from_Intel_HEX";
    const char *ext = "hex";
#elif defined(IMSPROG_FUZZ_IMAGE)
    const bool cap = sel & 1;
    const char *action = cap ? "actionExtract_from_ASUS_CAP" : "actionOpen";
    const char *ext = cap ? "cap" : "bin";
#else
#error "define IMSPROG_FUZZ_HEX, IMSPROG_FUZZ_IMAGE or IMSPROG_FUZZ_DAT"
#endif
    QString path = QDir(g_scratch).filePath(QStringLiteral("input.%1").arg(ext));
    writeFile(path, data + 1, size - 1);
    g_answerer->reset(path);
    MainWindow *w = new MainWindow;
    selectChip(w, chip);
    trigger(w, action);
    fuzzDestroy(w);
    QFile::remove(path);
    return 0;
}
#endif
