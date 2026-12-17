@echo off
setlocal ENABLEEXTENSIONS ENABLEDELAYEDEXPANSION

goto :SkipUsage

:Usage

    echo    usage: getsymcrypt.cmd arch inc_dir lib_dir
    echo example: getsymcrypt.cmd x64 D:\SymCrypt\inc D:\SymCrypt\build\lib
    echo.
    echo arch:    target architecture for staging destination (x86, x64, arm64, arm)
    echo inc_dir: directory containing SymCrypt headers (symcrypt.h)
    echo lib_dir: directory containing symcrypt_common.lib and symcrypt_generic.lib
    echo.
    echo Stages headers to TpmCmd\SymCryptInclude\{arch}\ and libs to TpmCmd\lib\{arch}\
    echo.
    echo NOTE: This command replaces headers and libs for the specified architecture only.
    echo.
    goto :ExitBatch

::------------------------------------
:: Force-abort the whole script chain via the Ctrl+C exit code, see
:: https://stackoverflow.com/questions/61781729/is-there-a-way-to-write-ctrl-c-in-a-batch-file
:ExitBatch
echo Y > %temp%\yes.txt
call :CtrlC < %temp%\yes.txt
color

:CtrlC
cmd /c exit -1073741510
::exit /B -1073741510

:SkipUsage

set FLAVOR=%1
set INC_DIR=%2
set LIB_DIR=%3

if [%2] equ [] (
    echo.
    echo ERROR: must specify SymCrypt include directory.
    goto :Usage
)
if [%3] equ [] (
    echo.
    echo ERROR: must specify SymCrypt lib directory.
    goto :Usage
)

if NOT EXIST TpmCmd\ (
    echo.
    echo ERROR: TpmCmd folder not found
    echo must be run above the TpmCmd folder in the TPM source tree.
    goto :Usage
)

if /I [%FLAVOR%] equ [x86] (
    set ARCH_SUBDIR=x86
) else if /I [%FLAVOR%] equ [x64] (
    set ARCH_SUBDIR=x64
) else if /I [%FLAVOR%] equ [arm64] (
    set ARCH_SUBDIR=arm64
) else if /I [%FLAVOR%] equ [arm] (
    set ARCH_SUBDIR=arm
) else (
    echo.
    echo ERROR: architecture must be x86, x64, arm64, or arm, was [%FLAVOR%]
    goto :Usage
)

set TARGET_LIB_FOLDER=lib\%ARCH_SUBDIR%
set TARGET_INC_FOLDER_ROOT=SymCryptInclude
set TARGET_INC_FOLDER=%TARGET_INC_FOLDER_ROOT%\%ARCH_SUBDIR%

rem *** VALIDATE SOURCE PATHS ***

if NOT EXIST %INC_DIR%\symcrypt.h (
    echo.
    echo ERROR: symcrypt.h not found in [%INC_DIR%].
    goto :Usage
)
if NOT EXIST %LIB_DIR%\symcrypt_common.lib (
    echo.
    echo ERROR: symcrypt_common.lib not found in [%LIB_DIR%].
    goto :Usage
)
if NOT EXIST %LIB_DIR%\symcrypt_generic.lib (
    echo.
    echo ERROR: symcrypt_generic.lib not found in [%LIB_DIR%].
    goto :Usage
)

rem *** DO COPIES ***
rem TODO: lib\{arch}\ is shared with OpenSSL (getossl stages there too).
rem       Once SymCrypt fully replaces OpenSSL, rd /s /q lib\{arch}\ here.

pushd TpmCmd\

rem Only remove the target architecture's subdirectory, not the entire root.
rem This preserves headers staged for other architectures.
if EXIST %TARGET_INC_FOLDER% (
    rd /s /q %TARGET_INC_FOLDER%
)
if NOT EXIST %TARGET_INC_FOLDER_ROOT% (
    mkdir %TARGET_INC_FOLDER_ROOT%
)

if NOT EXIST %TARGET_LIB_FOLDER% (
    mkdir %TARGET_LIB_FOLDER%
)

if NOT EXIST %TARGET_INC_FOLDER% (
    mkdir %TARGET_INC_FOLDER%
)

copy %LIB_DIR%\symcrypt_common.lib %TARGET_LIB_FOLDER%
copy %LIB_DIR%\symcrypt_generic.lib %TARGET_LIB_FOLDER%
@echo on
xcopy %INC_DIR%\*  %TARGET_INC_FOLDER%\*
