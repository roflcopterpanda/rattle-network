#!/bin/bash
# SPDX-License-Identifier: MIT
#
# check-specs.sh [ANTT-OPTION...]: checks the specs/ and lemmas/ of wire and udp with AnTT alone, so it needs no Rattle
# compiler. The code in src/ and the answers in proofs/ need the compiler, and aren't checked here. Neither are tcp and
# net, which use most of what the compiler generates: `bazel build //tcp //net` checks theirs.
#
# RATTLE is a checkout of Rattle, and ANTT the checker that its bootstrap builds in stage 0.

set -euo pipefail
cd "$(dirname "$0")/.."
RATTLE=$(realpath "${RATTLE:-../rattle}")
ANTT=${ANTT:-$RATTLE/rattle/build/cargo/release/antt}
out=$PWD/build/specs

rm -rf "$out/src"
mkdir -p "$out/src/specs/Lemmas"
ln -s "$PWD"/wire/specs/*.antt "$out/src/specs/"
ln -s "$PWD"/wire/lemmas/*.antt "$out/src/specs/Lemmas/"
rm "$out/src/specs/Lib.antt"
ln -s "$PWD/wire/specs/Lib.antt" "$out/src/specs.antt"
# The compiler generates `types` from the structs in src/. This stand-in has to match them.
ln -s "$PWD/tools/types.antt" "$out/src/types.antt"
printf 'pub mod types\npub mod specs\n' > "$out/src/Lib.antt"

# The files of core's specs that wire's lemmas use, and that need nothing from the compiler.
core=$out/core/src
rm -rf "$out/core"
mkdir -p "$core/specs/Numbers"
echo 'pub mod specs' > "$core/Lib.antt"
echo 'pub mod Numbers' > "$core/specs.antt"
printf 'pub mod Bits\npub mod Simd\n' > "$core/specs/Numbers.antt"
ln -s "$RATTLE"/rattle/library/core/specs/Numbers/{Bits,Simd}.antt "$core/specs/Numbers/"

semantics=$RATTLE/rattle/logic/semantics
cat > "$out/antt-project.json" <<END
{
  "name": "Mounted_wire",
  "mounts": {
    "Rattle.wire": ".",
    "Rattle.core": "core",
    "RattleDenotation": "$semantics/denotation",
    "RattleIeee": "$semantics/ieee",
    "RattleIntegers": "$semantics/integers",
    "RattleLanguage": "$semantics/language",
    "RattleMemory": "$semantics/memory",
    "RattleTrees": "$semantics/trees",
    "RattleOwnership": "$RATTLE/rattle/logic/ownership",
    "native": "$RATTLE/antt/lib/native",
    "std": "$RATTLE/antt/lib"
  },
  "native-extensions": ["nat", "char", "string"]
}
END
export ANTT_CACHE_DIR=${ANTT_CACHE_DIR:-$PWD/build/antt-cache}
# core's mount needs a project of its own, with the same mounts but wire.
sed '/"Rattle.wire"/d; s|"Mounted_wire"|"Mounted_core"|; s|"Rattle.core": "core"|"Rattle.core": "."|' \
  "$out/antt-project.json" > "$out/core/antt-project.json"
"$ANTT" check "$@" "$out/src"

# The same for udp, on top of wire.
udp=$out/udp/src
rm -rf "$out/udp"
mkdir -p "$udp/specs/Lemmas"
ln -s "$PWD"/udp/specs/*.antt "$udp/specs/"
ln -s "$PWD"/udp/lemmas/*.antt "$udp/specs/Lemmas/"
rm "$udp/specs/Lib.antt"
ln -s "$PWD/udp/specs/Lib.antt" "$udp/specs.antt"
ln -s "$PWD/tools/types-udp.antt" "$udp/types.antt"
printf 'pub mod types\npub mod specs\n' > "$udp/Lib.antt"
sed 's|"Mounted_wire"|"Mounted_udp"|; s|"Rattle.wire": "."|"Rattle.udp": ".", "Rattle.wire": ".."|; s|"Rattle.core": "core"|"Rattle.core": "../core"|
  s|"native": |"RattleGenerated": "'"$RATTLE"'/rattle/logic/generated", &|' "$out/antt-project.json" > "$out/udp/antt-project.json"
"$ANTT" check "$@" "$udp"
