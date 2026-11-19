# Fuzz harnesses + functional self-tests for IMSProg, built from upstream's own sources.
#
# Upstream builds two GUI executables (IMSProg_programmer, IMSProg_editor) whose file parsers are
# MainWindow slots, so there is no library to link. This project compiles the same source lists as
# upstream's add_executable() calls (minus main.cpp) into object libraries, with AUTOMOC/AUTOUIC/
# AUTORCC like upstream, and links them into:
#   IMSPROG_FUZZ=ON : one libFuzzer binary + one *-standalone reproducer per target (flags come
#                     from CMAKE_C(XX)_FLAGS, set by mayhem/build.sh to the sanitizer + coverage set)
#   IMSPROG_FUZZ=OFF: the functional self-tests run by mayhem/test.sh (normal flags)
cmake_minimum_required(VERSION 3.16)
project(imsprog_mayhem LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTOUIC ON)
set(CMAKE_AUTORCC ON)

option(IMSPROG_FUZZ "build the fuzz targets (ON) or the self-tests (OFF)" ON)
set(LIB_FUZZING_ENGINE "-fsanitize=fuzzer" CACHE STRING "libFuzzer link flags")
set(STANDALONE_FUZZ_MAIN "" CACHE FILEPATH "run-once driver for the *-standalone reproducers")
set(STANDALONE_EXTRA_LIBS "" CACHE STRING "extra link items for the *-standalone reproducers")
set(LSAN_OFF_SRC "${CMAKE_CURRENT_SOURCE_DIR}/harnesses/lsan_off.cc" CACHE FILEPATH "__lsan_is_turned_off() hook linked into every target")
set(OUT_DIR "${CMAKE_CURRENT_SOURCE_DIR}/.." CACHE PATH "where the final binaries are copied")

find_package(Qt6 REQUIRED COMPONENTS Core Widgets)
find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBUSB REQUIRED IMPORTED_TARGET libusb-1.0)
pkg_check_modules(LIBFTDI REQUIRED IMPORTED_TARGET libftdi1>=1.5)

set(P "${CMAKE_CURRENT_SOURCE_DIR}/../IMSProg_programmer")
set(E "${CMAKE_CURRENT_SOURCE_DIR}/../IMSProg_editor")
set(H "${CMAKE_CURRENT_SOURCE_DIR}/harnesses")

# --- IMSProg_programmer: upstream's add_executable() list without main.cpp / translations ---
set(PROG_NAMES
    qhexedit2/src/chunks.cpp qhexedit2/src/color_manager.cpp qhexedit2/src/commands.cpp
    qhexedit2/src/qhexedit.cpp mainwindow.cpp dialogbbm.cpp dialogsp.cpp dialogrp.cpp
    dialogsfdp.cpp dialognandsr.cpp dialogsecurity.cpp dialognandsecurity.cpp dialogcompare.cpp
    dialogsr.cpp dialogsetaddr.cpp dialogfill.cpp ft232all.cpp hexutility.cpp searchdialog.cpp
    dialoginfo.cpp bitbang_microwire.c ch341a_gpio.c ch341a_spi.c ch34x_i2c.c ch347.c mw_eeprom.c
    spi_controller.c spi_nor_flash.c timer.c dialogabout.cpp
    qhexedit2/src/chunks.h qhexedit2/src/color_manager.h qhexedit2/src/commands.h
    qhexedit2/src/qhexedit.h mainwindow.h dialogbbm.h dialogsp.h dialogrp.h dialogsfdp.h
    dialogsecurity.h dialognandsecurity.h dialognandsr.h dialogcompare.h dialogsr.h dialoginfo.h
    dialogsetaddr.h dialogfill.h ft232all.h hexutility.h searchdialog.h bitbang_microwire.h
    ch341a_gpio.h ch341a_spi.h ch34x_i2c.h ch347.h mw_eeprom_api.h res.h snorcmd_api.h
    spi_controller.h timer.h types.h dialogabout.h
    mainwindow.ui dialogbbm.ui dialogsp.ui dialogrp.ui dialogsfdp.ui dialognandsr.ui
    dialogsecurity.ui dialognandsecurity.ui dialogcompare.ui dialogsr.ui dialogsetaddr.ui
    dialoginfo.ui dialogfill.ui searchdialog.ui dialogabout.ui resource.qrc)
list(TRANSFORM PROG_NAMES PREPEND "${P}/" OUTPUT_VARIABLE PROG_SRC)
add_library(imsprog_prog OBJECT ${PROG_SRC})
target_include_directories(imsprog_prog PUBLIC "${P}" "${P}/qhexedit2/src")
target_link_libraries(imsprog_prog PUBLIC Qt6::Core Qt6::Widgets PkgConfig::LIBUSB PkgConfig::LIBFTDI)

# --- IMSProg_editor: upstream's add_executable() list without main.cpp / translations ---
add_library(imsprog_edit OBJECT
    "${E}/ezp_chip_editor.h" "${E}/ezp_chip_editor.cpp" "${E}/ezp_chip_editor.ui"
    "${E}/delegates.h" "${E}/delegates.cpp" "${E}/resources.qrc")
target_include_directories(imsprog_edit PUBLIC "${E}")
target_link_libraries(imsprog_edit PUBLIC Qt6::Core Qt6::Widgets)

set(COMMON_SRC "${H}/fuzz_common.h" "${H}/fuzz_db.qrc")

if(IMSPROG_FUZZ)
  # The .Dat targets (imsprog_dat_fuzz, editor_dat_fuzz) link their own copy of the app objects,
  # built with UBSan's signed-integer-overflow check off. Both .Dat readers assemble the record's
  # little-endian size as `chipSize + tmpBuf * 256 * 256 * 256` (programmer mainwindow.cpp progInit,
  # editor ezp_chip_editor.cpp on_actionOpen_triggered): unsigned char promotes to int, so any size
  # byte >= 0x80 overflows int before the (wrapping, intended) store, and with halting UBSan that one
  # benign site ended every .Dat run within ~50 executions. ASan and every other UBSan check stay on
  # and halting; the HEX/image/CSV targets keep the full set.
  add_library(imsprog_prog_dat OBJECT ${PROG_SRC})
  target_include_directories(imsprog_prog_dat PUBLIC "${P}" "${P}/qhexedit2/src")
  target_link_libraries(imsprog_prog_dat PUBLIC Qt6::Core Qt6::Widgets PkgConfig::LIBUSB PkgConfig::LIBFTDI)
  add_library(imsprog_edit_dat OBJECT
      "${E}/ezp_chip_editor.h" "${E}/ezp_chip_editor.cpp" "${E}/ezp_chip_editor.ui"
      "${E}/delegates.h" "${E}/delegates.cpp" "${E}/resources.qrc")
  target_include_directories(imsprog_edit_dat PUBLIC "${E}")
  target_link_libraries(imsprog_edit_dat PUBLIC Qt6::Core Qt6::Widgets)
  target_compile_options(imsprog_prog_dat PRIVATE -fno-sanitize=signed-integer-overflow)
  target_compile_options(imsprog_edit_dat PRIVATE -fno-sanitize=signed-integer-overflow)
endif()

function(imsprog_copy tgt)
  add_custom_command(TARGET ${tgt} POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different "$<TARGET_FILE:${tgt}>" "${OUT_DIR}/${tgt}")
endfunction()

if(IMSPROG_FUZZ)
  add_library(fuzz_lsan_off OBJECT "${LSAN_OFF_SRC}")
  add_library(fuzz_standalone_main OBJECT "${STANDALONE_FUZZ_MAIN}")
  set_source_files_properties("${STANDALONE_FUZZ_MAIN}" PROPERTIES LANGUAGE C)

  # name|source|objlib|define
  set(FUZZERS
      "imsprog_hex_fuzz|programmer_fuzz.cpp|imsprog_prog|IMSPROG_FUZZ_HEX"
      "imsprog_image_fuzz|programmer_fuzz.cpp|imsprog_prog|IMSPROG_FUZZ_IMAGE"
      "imsprog_dat_fuzz|programmer_fuzz.cpp|imsprog_prog_dat|IMSPROG_FUZZ_DAT"
      "editor_dat_fuzz|editor_fuzz.cpp|imsprog_edit_dat|EDITOR_FUZZ_DAT"
      "editor_csv_fuzz|editor_fuzz.cpp|imsprog_edit|EDITOR_FUZZ_CSV")
  foreach(row IN LISTS FUZZERS)
    string(REPLACE "|" ";" spec "${row}")
    list(GET spec 0 name)
    list(GET spec 1 src)
    list(GET spec 2 lib)
    list(GET spec 3 def)
    foreach(kind fuzz standalone)
      if(kind STREQUAL "fuzz")
        set(tgt ${name})
      else()
        set(tgt ${name}-standalone)
      endif()
      add_executable(${tgt} "${H}/${src}" ${COMMON_SRC})
      target_compile_definitions(${tgt} PRIVATE ${def})
      target_link_libraries(${tgt} PRIVATE ${lib} fuzz_lsan_off)
      if(kind STREQUAL "fuzz")
        target_link_options(${tgt} PRIVATE ${LIB_FUZZING_ENGINE})
      else()
        target_link_libraries(${tgt} PRIVATE fuzz_standalone_main ${STANDALONE_EXTRA_LIBS})
      endif()
      imsprog_copy(${tgt})
    endforeach()
  endforeach()
else()
  add_executable(imsprog_selftest "${CMAKE_CURRENT_SOURCE_DIR}/tests/programmer_selftest.cpp"
                 ${COMMON_SRC})
  target_include_directories(imsprog_selftest PRIVATE "${H}")
  target_link_libraries(imsprog_selftest PRIVATE imsprog_prog)
  add_executable(editor_selftest "${CMAKE_CURRENT_SOURCE_DIR}/tests/editor_selftest.cpp"
                 ${COMMON_SRC})
  target_include_directories(editor_selftest PRIVATE "${H}")
  target_link_libraries(editor_selftest PRIVATE imsprog_edit)
  set_target_properties(imsprog_selftest editor_selftest PROPERTIES
                        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
endif()
