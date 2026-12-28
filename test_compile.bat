@echo off
echo Testing loader compilation with MSVC...
echo.
echo Generated files:
dir test_full.* | find ".c" && dir test_full.* | find ".h"
echo.
echo To compile test_full.c with MSVC:
echo   cl /nologo /W3 /O2 test_full.c /link user32.lib ntdll.lib
echo.
echo Or with MinGW:
echo   gcc -o test_full.exe test_full.c -luser32 -lntdll
echo.
echo Headers generated:
findstr /C:"EXTERN_C" test_full.h
