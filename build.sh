#!/bin/sh
# Build gdb-mcp with FPC.
set -e
cd "$(dirname "$0")"
mkdir -p target
fpc -O2 -Mobjfpc -Sh \
    -Fusrc/main/pascal \
    -FUtarget \
    -FEtarget \
    -ogdb-mcp \
    src/main/pascal/Main.pas
