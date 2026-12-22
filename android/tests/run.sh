#!/usr/bin/env bash
# Build lib/ for this PC with AddressSanitizer and UBSan, and run the receiver
# tests against it. No device, no Android build: a compiler, Python 3 with
# `cryptography`, and an AOSP checkout for libplist and BoringSSL.
#
#   android/tests/run.sh [test name ...]
#
# TREE     the AOSP checkout (default: two levels above this repo)
# OUT      where to put the objects (default: a directory under $TMPDIR)
# CRYPTO   the libcrypto.a to link (default: the tree's own host build of
#          BoringSSL, which is the library the device uses)
#
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd "$here/../.." && pwd)
TREE=${TREE:-$(cd "$repo/../.." && pwd)}
OUT=${OUT:-${TMPDIR:-/tmp}/uxplay-tests-$(id -u)}
CRYPTO=${CRYPTO:-$TREE/out/soong/.intermediates/external/boringssl/libcrypto_static/linux_glibc_x86_64_static/libcrypto_static.a}
CC=${CC:-gcc}
[[ -f $CRYPTO ]] || { echo "run.sh: no $CRYPTO; build it with: m libcrypto_static" >&2; exit 2; }
mkdir -p "$OUT/lib" "$OUT/plist"

# -DNDEBUG as Soong builds it: a check that is only an assert() is not a check.
# playfair reads unaligned words on purpose, which UBSan would report.
san=(-g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize=alignment -DNDEBUG)
defs=(-DSTANDALONE -DTARGET_POSIX -D_LINUX -D_REENTRANT -DNOHOLD -DPLIST_210 -DPLIST_230)
plist=$TREE/external/libplist
inc=(-I"$repo/lib" -I"$repo/lib/llhttp" -I"$repo/lib/playfair" -I"$repo/android/include"
     -I"$plist/include" -I"$TREE/external/boringssl/include")

jobs=()
build() {  # build <object> <source> <flags...>
  local obj=$1 src=$2; shift 2
  [[ $obj -nt $src && $obj -nt $OUT/.headers ]] && return
  "$CC" "${san[@]}" "$@" -w -fPIC -c "$src" -o "$obj" & jobs+=($!)
}
# Any header change rebuilds everything: lib/ includes .h files that hold code.
newest=$(find "$repo/lib" "$repo/android/include" "$here" "$plist" \( -name '*.h' -o -name run.sh \) \
              -newer "$OUT/.headers" -print -quit 2>/dev/null || true)
[[ -f $OUT/.headers && -z $newest ]] || touch "$OUT/.headers"

for f in "$repo"/lib/*.c "$repo"/lib/llhttp/*.c "$repo"/lib/playfair/*.c "$repo"/android/dns_sd_android.c \
         "$here/receiver_host.c"; do
  own=()
  [[ $f != */playfair/* ]] || own=(-fno-sanitize=shift,signed-integer-overflow)  # it hashes in signed ints
  build "$OUT/lib/$(basename "$(dirname "$f")")-$(basename "$f" .c).o" "$f" "${defs[@]}" "${inc[@]}" "${own[@]}"
done
for f in "$plist"/src/*.c "$plist"/libcnary/node*.c; do
  build "$OUT/plist/$(basename "$(dirname "$f")")-$(basename "$f" .c).o" "$f" -DHAVE_CONFIG_H \
        -DNODE_MAX_DEPTH=32 -DBPLIST_EXPANSION_SLACK=4096 \
        -I"$plist/android" -I"$plist/src" -I"$plist/libcnary/include" -I"$plist/include"
done
for j in "${jobs[@]}"; do wait "$j"; done

"$CC" "${san[@]}" -o "$OUT/receiver_host" "$OUT"/lib/*.o "$OUT"/plist/*.o "$CRYPTO" -lpthread -lm
# The sender needs FairPlay's key unwrap too, and there is one copy of it.
"$CC" -O1 -w -fPIC -shared -I"$repo/lib/playfair" -o "$OUT/libplayfair.so" "$repo"/lib/playfair/*.c

# On a loopback of its own where the system allows that: a packet from another
# program on this one can land on a port of ours, and be taken for a sender's.
private=(unshare -rn sh -c 'ip link set lo up && exec "$@"' sh)
"${private[@]}" true 2>/dev/null || private=()
exec "${private[@]}" env RECEIVER_HOST="$OUT/receiver_host" PLAYFAIR="$OUT/libplayfair.so" PYTHONDONTWRITEBYTECODE=1 \
  python3 "$here/test_receiver.py" "$@"
