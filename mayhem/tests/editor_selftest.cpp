// Known-answer functional tests for IMSProg_editor. Upstream ships no test suite, so these drive
// the real editor MainWindow (offscreen) through File > Open / Save / Export to CSV / Import from
// CSV and assert the table contents and the bytes written.
// Output: one "ok N - name" / "not ok N - name" line per test, then "# passed P failed F".
#include "fuzz_common.h"
#include "ezp_chip_editor.h"

#include <QAction>
#include <QTableView>

#include <cstdio>

static DialogAnswerer *g_answerer;
static QString g_scratch;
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

static QAbstractItemModel *modelOf(MainWindow *w) {
    QTableView *t = w->findChild<QTableView *>("tableView");
    return t ? t->model() : nullptr;
}
static QString cell(MainWindow *w, int r, int c) {
    QAbstractItemModel *m = modelOf(w);
    return m ? m->data(m->index(r, c)).toString() : QString("<no model>");
}
static void run(MainWindow *w, const char *action, const QString &path) {
    g_answerer->reset(path);
    w->findChild<QAction *>(action)->trigger();
}
static QByteArray readAll(const QString &p) {
    QFile f(p);
    return f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray();
}
static QString path(const char *n) { return QDir(g_scratch).filePath(n); }

int main() {
    g_scratch = fuzzScratchDir();
    g_answerer = new DialogAnswerer;
    fuzzMakeApp(g_scratch, g_answerer);
    QString userDir = QDir(g_scratch).filePath("data/imsprog");
    QDir().mkpath(userDir);
    qApp->setProperty("app/translationDirectory", QString());
    qApp->setProperty("app/systemChipDatabaseFile", QString());
    qApp->setProperty("app/userChipDatabaseFile", QDir(userDir).filePath("IMSProg.Dat"));

    QFile res(":/imsprog-fuzz/IMSProg.Dat");
    res.open(QIODevice::ReadOnly);
    const QByteArray shipped = res.readAll();
    const QByteArray head = shipped.left(3 * 0x44);
    writeFile(path("db.Dat"), reinterpret_cast<const uint8_t *>(head.constData()), size_t(head.size()));
    writeFile(path("full.Dat"), reinterpret_cast<const uint8_t *>(shipped.constData()),
              size_t(shipped.size()));

    // 1. Open the shipped database
    {
        MainWindow *w = new MainWindow;
        run(w, "actionOpen", path("full.Dat"));
        QAbstractItemModel *m = modelOf(w);
        // the shipped file ends with an all-zero terminator record, which is not a row
        check("open: one row per 0x44-byte record", m && m->rowCount() == shipped.size() / 0x44 - 1,
              m ? QString::number(m->rowCount()) : QString("no model"));
        check("open: record 0 type/manufacturer/name",
              cell(w, 0, 0) == "SPI_FLASH" && cell(w, 0, 1) == "SPANSION" && cell(w, 0, 2) == "FL016AIF",
              cell(w, 0, 0) + "|" + cell(w, 0, 1) + "|" + cell(w, 0, 2));
        check("open: record 0 JEDEC ID", cell(w, 0, 3) == "0x010214", cell(w, 0, 3));
        check("open: record 0 size", cell(w, 0, 4) == "2 M", cell(w, 0, 4));
        QFile::remove(path("out.Dat"));
        run(w, "actionSave", path("out.Dat"));
        check("save: shipped database round-trips byte for byte", readAll(path("out.Dat")) == shipped,
              QString::number(readAll(path("out.Dat")).size()));
        fuzzDestroy(w);
    }
    // 2. Save re-encodes the table: the records written are the records read
    {
        MainWindow *w = new MainWindow;
        run(w, "actionOpen", path("db.Dat"));
        QFile::remove(path("out.Dat"));
        run(w, "actionSave", path("out.Dat"));
        QByteArray out = readAll(path("out.Dat"));
        check("save: records round-trip + zero terminator record",
              out == head + QByteArray(0x44, '\0'), out.toHex() + " vs " + head.toHex());
        // 3. Export to CSV (all rows)
        QFile::remove(path("out.csv"));
        run(w, "actionExport_to_CSV_2", path("out.csv"));
        QList<QByteArray> lines = readAll(path("out.csv")).split('\n');
        check("csv export: header", lines.size() >= 4 && lines[0] ==
              "Type;Manufacture;IC Name;JEDEC ID;SIZE;Block size;Type HEX;Algorithm;Delay;Extend;EEPROM;EEPROM pages;VCC",
              lines.value(0));
        check("csv export: three data rows", lines.size() == 5 && lines[4].isEmpty(),
              QString::number(lines.size()));
        check("csv export: row 1 starts with record 0",
              lines.value(1) == ("SPI_FLASH;SPANSION;FL016AIF;0x010214;2 M;256;0x00;0x00;1000;0x00;0x0040;0x00;3.3 V"), lines.value(1));
        fuzzDestroy(w);
    }
    // 4. Import from CSV appends rows
    {
        MainWindow *w = new MainWindow;
        run(w, "actionOpen", path("db.Dat"));
        QByteArray csv =
            "Type;Manufacture;IC Name;JEDEC ID;SIZE;Block size;Type HEX;Algorithm;Delay;Extend;EEPROM;EEPROM pages;VCC\n"
            "24_EEPROM;ACME;AC24C02;0x000000;256;8;0x01;0x00;0;0x00;0x0000;0x00;3.3 V\n";
        writeFile(path("in.csv"), reinterpret_cast<const uint8_t *>(csv.constData()), size_t(csv.size()));
        run(w, "actionImport_from_CSV", path("in.csv"));
        check("csv import: one row appended", modelOf(w) && modelOf(w)->rowCount() == 4,
              modelOf(w) ? QString::number(modelOf(w)->rowCount()) : QString());
        check("csv import: fields", cell(w, 3, 0) == "24_EEPROM" && cell(w, 3, 1) == "ACME" &&
                                        cell(w, 3, 2) == "AC24C02" && cell(w, 3, 12) == "3.3 V",
              cell(w, 3, 0) + "|" + cell(w, 3, 1) + "|" + cell(w, 3, 2) + "|" + cell(w, 3, 12));
        check("csv import: no warning", g_answerer->messageBoxes == 0);
        fuzzDestroy(w);
        w = new MainWindow;
        run(w, "actionOpen", path("db.Dat"));
        QByteArray bad = "not a csv\n";
        writeFile(path("bad.csv"), reinterpret_cast<const uint8_t *>(bad.constData()), size_t(bad.size()));
        run(w, "actionImport_from_CSV", path("bad.csv"));
        check("csv import: bad header -> warning, no rows",
              g_answerer->messageBoxes == 1 && modelOf(w)->rowCount() == 3);
        fuzzDestroy(w);
    }
    printf("# passed %d failed %d\n", g_passed, g_failed);
    return g_failed ? 1 : 0;
}
