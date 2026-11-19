// Known-answer functional tests for IMSProg (IMSProg_programmer). Upstream ships no test suite, so
// these drive the real MainWindow (offscreen) through the same menu actions a user would and
// assert the resulting buffer bytes, CRC32 field, chip parameters and error dialogs.
// Output: one "ok N - name" / "not ok N - name" line per test, then "# passed P failed F".
#include "fuzz_common.h"
#include "mainwindow.h"
#include "qhexedit.h"

#include <QAction>
#include <QComboBox>
#include <QLineEdit>

#include <cstdio>
#include <functional>

static DialogAnswerer *g_answerer;
static QString g_scratch, g_userDat;
static int g_passed, g_failed, g_n;

static void check(const char *name, bool ok, const QString &detail = QString()) {
    ++g_n;
    if (ok) {
        g_passed++;
        printf("ok %d - %s\n", g_n, name);
    } else {
        g_failed++;
        printf("not ok %d - %s %s\n", g_n, name, qPrintable(detail));
    }
    fflush(stdout);
}

static QByteArray bufferOf(MainWindow *w) {
    QHexEdit *he = w->findChild<QHexEdit *>();
    return he ? he->data() : QByteArray();
}
static QString crcOf(MainWindow *w) {
    QLineEdit *e = w->findChild<QLineEdit *>("crcEdit");
    return e ? e->text().trimmed().toUpper() : QString("<no crcEdit>");
}
static QComboBox *combo(MainWindow *w, const char *n) { return w->findChild<QComboBox *>(n); }

static bool selectChip(MainWindow *w, int type, const char *man, const char *name) {
    combo(w, "comboBox_type")->setCurrentIndex(type);
    int i = combo(w, "comboBox_man")->findText(man);
    if (i < 0) return false;
    combo(w, "comboBox_man")->setCurrentIndex(i);
    i = combo(w, "comboBox_name")->findText(name);
    if (i < 0) return false;
    combo(w, "comboBox_name")->setCurrentIndex(i);
    return true;
}

static QString putFile(const char *name, const QByteArray &content) {
    QString p = QDir(g_scratch).filePath(name);
    writeFile(p, reinterpret_cast<const uint8_t *>(content.constData()), size_t(content.size()));
    return p;
}

static void importFile(MainWindow *w, const char *action, const QString &path) {
    g_answerer->reset(path);
    w->findChild<QAction *>(action)->trigger();
}

static QByteArray filled(int n, char c) { return QByteArray(n, c); }

int main() {
    g_scratch = fuzzScratchDir();
    g_answerer = new DialogAnswerer;
    fuzzMakeApp(g_scratch, g_answerer);
    QString userDir = QDir(g_scratch).filePath("data/imsprog");
    QDir().mkpath(userDir);
    g_userDat = QDir(userDir).filePath("IMSProg.Dat");
    QFile::remove(g_userDat);
    qApp->setProperty("app/translationDirectory", QString());
    qApp->setProperty("app/systemChipDatabaseFile", QString(":/imsprog-fuzz/IMSProg.Dat"));
    qApp->setProperty("app/userChipDatabaseFile", g_userDat);
    qApp->setProperty("app/userConfigFile", QDir(userDir).filePath("config.ini"));

    // 1. shipped chip database: manufacturers, chip parameters applied on selection
    {
        MainWindow *w = new MainWindow;
        QComboBox *man = combo(w, "comboBox_man");
        check("db: SPI manufacturers listed", man->count() > 20 && man->findText("Boya") > 0 &&
                                                  man->findText("SPANSION") > 0,
              QString::number(man->count()));
        bool sel = selectChip(w, 0, "Boya", "BY25Q05AW");
        check("db: select Boya BY25Q05AW", sel);
        check("db: chip size 64K applied", combo(w, "comboBox_size")->currentData().toUInt() == 65536,
              combo(w, "comboBox_size")->currentText());
        check("db: buffer resized to 64K of 0xFF", bufferOf(w) == filled(65536, char(0xff)),
              QString::number(bufferOf(w).size()));
        sel = selectChip(w, 1, "ST", "M24C02");
        check("db: 24C02 page size 8", sel && combo(w, "comboBox_page")->currentData().toUInt() == 8,
              combo(w, "comboBox_page")->currentText());
        fuzzDestroy(w);
    }
    // 2. Intel HEX, no chip selected: only address 0 of the editor buffer is accepted (any higher
    //    address is "larger than the size of the chip", which is 0)
    {
        MainWindow *w = new MainWindow;
        importFile(w, "actionImport_from_Intel_HEX", putFile("a.hex", ":0100000041BE\n:00000001FF\n"));
        QByteArray want = filled(256, char(0xff));
        want[0] = 0x41;
        check("hex: no chip, byte at 0 imported", bufferOf(w) == want, bufferOf(w).left(20).toHex());
        check("hex: no chip, no error dialog", g_answerer->messageBoxes == 0);
        check("hex: CRC32 field", crcOf(w) == "CB3852D3", crcOf(w));
        fuzzDestroy(w);
        w = new MainWindow;
        importFile(w, "actionImport_from_Intel_HEX",
                   putFile("a2.hex", ":10000000000102030405060708090A0B0C0D0E0F78\n:00000001FF\n"));
        check("hex: no chip, address 1 -> one error dialog", g_answerer->messageBoxes == 1,
              QString::number(g_answerer->messageBoxes));
        fuzzDestroy(w);
    }
    // 3. Intel HEX with a selected chip and an extended linear address record
    {
        MainWindow *w = new MainWindow;
        selectChip(w, 1, "ST", "M24C02");
        importFile(w, "actionImport_from_Intel_HEX",
                   putFile("b.hex", ":020000040000FA\n:04008000DEADBEEF44\n:00000001FF\n"));
        QByteArray want = filled(256, char(0xff));
        want[0x80] = char(0xde); want[0x81] = char(0xad); want[0x82] = char(0xbe); want[0x83] = char(0xef);
        check("hex: 24C02, bytes at 0x80", bufferOf(w) == want, bufferOf(w).mid(0x7e, 8).toHex());
        check("hex: 24C02, no error dialog", g_answerer->messageBoxes == 0);
        fuzzDestroy(w);
    }
    // 4. Intel HEX checksum error and address beyond the chip: rejected with one error dialog
    {
        MainWindow *w = new MainWindow;
        importFile(w, "actionImport_from_Intel_HEX", putFile("c.hex", ":0100000041FF\n"));
        check("hex: bad checksum -> one error dialog", g_answerer->messageBoxes == 1,
              QString::number(g_answerer->messageBoxes));
        fuzzDestroy(w);
        w = new MainWindow;
        selectChip(w, 1, "HOLTEK", "HT24C01");
        importFile(w, "actionImport_from_Intel_HEX", putFile("d.hex", ":0102000055A8\n"));
        check("hex: address past 128-byte chip -> one error dialog", g_answerer->messageBoxes == 1,
              QString::number(g_answerer->messageBoxes));
        check("hex: address past chip leaves buffer blank", bufferOf(w) == filled(128, char(0xff)),
              QString::number(bufferOf(w).size()));
        fuzzDestroy(w);
        w = new MainWindow;
        importFile(w, "actionImport_from_Intel_HEX", putFile("e.hex", "garbage\n"));
        check("hex: non-HEX text -> one error dialog", g_answerer->messageBoxes == 1);
        fuzzDestroy(w);
    }
    // 5. .bin image open (no chip: buffer becomes the file) and size check against a chip
    {
        QByteArray img;
        for (int i = 0; i < 300; i++) img.append(char((i * 7) & 0xff));
        MainWindow *w = new MainWindow;
        importFile(w, "actionOpen", putFile("img.bin", img));
        check("bin: no chip, buffer == file", bufferOf(w) == img, QString::number(bufferOf(w).size()));
        check("bin: CRC32 field", crcOf(w) == "E000B1FB", crcOf(w));
        fuzzDestroy(w);
        w = new MainWindow;
        selectChip(w, 1, "HOLTEK", "HT24C01");
        importFile(w, "actionOpen", putFile("img.bin", img));
        check("bin: 300-byte file on 128-byte chip -> error dialog",
              g_answerer->messageBoxes == 1 && bufferOf(w) == filled(128, char(0xff)));
        fuzzDestroy(w);
        w = new MainWindow;
        selectChip(w, 1, "ST", "M24C02");
        importFile(w, "actionOpen", putFile("small.bin", QByteArray("\x01\x02\x03", 3)));
        QByteArray want = filled(256, char(0xff));
        want[0] = 1; want[1] = 2; want[2] = 3;
        check("bin: short file on 24C02, rest stays 0xFF", bufferOf(w) == want);
        fuzzDestroy(w);
    }
    // 6. ASUS .CAP: the 0x800-byte header is stripped
    {
        QByteArray cap = filled(0x800, 'H');
        cap.append("BIOS-PAYLOAD-0123456789");
        MainWindow *w = new MainWindow;
        importFile(w, "actionExtract_from_ASUS_CAP", putFile("fw.cap", cap));
        check("cap: header stripped", bufferOf(w) == QByteArray("BIOS-PAYLOAD-0123456789"),
              bufferOf(w).left(32));
        fuzzDestroy(w);
    }
    // 7. user chip database overrides the shipped one
    {
        QByteArray rec(0x44, '\0');
        const char txt[] = "SPI_FLASH,TestMan,TestChip";
        memcpy(rec.data(), txt, sizeof(txt) - 1);
        rec[0x30] = 0x11; rec[0x31] = 0x40; rec[0x32] = 0xef;    // JEDEC
        rec[0x36] = 0x02;                                          // size 0x20000 = 128K
        rec[0x39] = 0x01;                                          // sector 256
        rec[0x40] = 0x40;                                          // block 64K
        QByteArray db = rec;
        QByteArray rec2 = rec;
        memcpy(rec2.data(), "SPI_FLASH,TestMan,OtherChip", 27);
        rec2[0x36] = 0x04;                                         // 256K
        db.append(rec2);
        writeFile(g_userDat, reinterpret_cast<const uint8_t *>(db.constData()), size_t(db.size()));
        MainWindow *w = new MainWindow;
        QComboBox *man = combo(w, "comboBox_man");
        check("userdb: only the user manufacturer", man->count() == 2 && man->itemText(1) == "TestMan",
              QString::number(man->count()));
        bool sel = selectChip(w, 0, "TestMan", "OtherChip");
        check("userdb: two chips under TestMan", sel && combo(w, "comboBox_name")->count() == 3);
        check("userdb: OtherChip size 256K", combo(w, "comboBox_size")->currentData().toUInt() == 262144);
        check("userdb: buffer 256K", bufferOf(w).size() == 262144);
        fuzzDestroy(w);
        QFile::remove(g_userDat);
    }
    printf("# passed %d failed %d\n", g_passed, g_failed);
    return g_failed ? 1 : 0;
}
