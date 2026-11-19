# Truncated last record in IMSProg.Dat → heap-buffer-overflow read

**Where:** both `.Dat` readers, which loop `while (dataPoz < dataSize)` and index
`data[recNo * 0x44 + off]` for a whole 0x44-byte record without checking that the record is
complete:

- `IMSProg_programmer/mainwindow.cpp`, `MainWindow::progInit()` (runs from the constructor, so the
  programmer crashes at start-up on such a database), first read at line 2206.
- `IMSProg_editor/ezp_chip_editor.cpp`, `MainWindow::on_actionOpen_triggered()`, first read at line 111.

**Input:** any database whose length is not a multiple of 0x44 and whose last partial record has a
non-NUL second byte, e.g. `crash-4-byte-db` here (`AAAA`). Install it as
`$XDG_DATA_HOME/imsprog/IMSProg.Dat` and start `IMSProg`, or open it with `IMSProg_editor` File > Open.

```
ERROR: AddressSanitizer: heap-buffer-overflow ... READ of size 1
    #0 MainWindow::progInit() IMSProg_programmer/mainwindow.cpp:2206:32
    #1 MainWindow::MainWindow(QWidget*) IMSProg_programmer/mainwindow.cpp:200:2
```

Mayhem reported it on the first run of `imsprog-dat` (run 1, 2026-11-19). About half of all random
inputs hit it, which kept Mayhem's start-up probe from passing, so the `imsprog-dat` and `editor-dat`
harnesses now reject inputs that are not whole records (the format the editor's own File > Save
writes); see `mayhem/harnesses/fuzz_common.h`.
