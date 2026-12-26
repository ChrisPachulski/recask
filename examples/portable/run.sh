#!/bin/bash
# Compare original source releases compiled natively and translated from arm64.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
cache="$here/work"
mkdir -p "$cache"
work=$(mktemp -d "$cache/run.XXXXXX")
echo "Results in $work"
cd "$work"
export LC_ALL=C
unset LUA_INIT LUA_INIT_5_4 LUA_PATH LUA_CPATH LUA_PATH_5_4 LUA_CPATH_5_4
fetch() {
    local url=$1 digest=$2 archive="$cache/${1##*/}"
    if [[ ! -f "$archive" ]]; then
        curl -fsSL --proto '=https' --retry 2 --max-time 120 "$url" -o download.part
        echo "$digest  download.part" | shasum -a 256 -c -
        mv download.part "$archive"
    fi
    echo "$digest  $archive" | shasum -a 256 -c -
    tar -xzf "$archive"
}
translate() {
    "$root/sbtenv/bin/python" "$root/tools/translate.py" "$1.arm64" "out-$1" >"$1.log" ||
        { tail -30 "$1.log"; exit 1; }
}
lua_suite() {
    fetch https://www.lua.org/ftp/lua-5.4.8.tar.gz 4f18ddae154e793e46eeab727c59ef1c0c0c2b744e7b94219710d76f530629ae
    local src=lua-5.4.8/src arch file
    local files=()
    for file in "$src"/*.c; do
        case "$file" in */luac.c|*/onelua.c) continue ;; esac
        files+=("$file")
    done
    for arch in arm64 x86_64; do
        clang -O2 -arch "$arch" -DLUA_USE_MACOSX "${files[@]}" -o "lua.$arch"
    done
    translate lua
    ./lua.x86_64 -E "$here/workload.lua" native.bin >lua.native.txt
    ./out-lua/translated -E "$here/workload.lua" translated.bin >lua.translated.txt
    test -s native.bin && test -s lua.native.txt || exit 1
    cmp lua.native.txt lua.translated.txt
    cmp native.bin translated.bin
    echo "PASS Lua 5.4.8 output and binary file"
}
zlib_suite() {
    fetch https://www.zlib.net/zlib-1.4.tar.gz 02dd159783677a749c04adbdd02b55b8a2bcc7e054f51b76b549199a916ad584
    local src=zlib-1.4 arch
    for arch in arm64 x86_64; do
        clang -O2 -arch "$arch" -DZ_HAVE_UNISTD_H -I"$src" "$src"/*.c "$src/test/minigzip.c" -o "minigzip.$arch"
    done
    translate minigzip
    cat "$src"/{deflate,inflate,crc32}.c >input
    ./minigzip.x86_64 <input >native.gz
    ./out-minigzip/translated <input >translated.gz
    cmp native.gz translated.gz
    ./out-minigzip/translated -d <native.gz >translated.txt
    ./minigzip.x86_64 -d <translated.gz >native.txt
    cmp input native.txt
    cmp input translated.txt
    echo "PASS zlib 1.4 compressed bytes and both cross-architecture round trips"
}
case "${1:-all}" in
    lua) lua_suite ;;
    zlib) zlib_suite ;;
    all) lua_suite; zlib_suite ;;
    *) echo "usage: $0 [lua|zlib|all]" >&2; exit 2 ;;
esac
