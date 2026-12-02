#!/usr/bin/env bash
set -euo pipefail
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build=$(mktemp -d)
trap 'rm -rf -- "$build"' EXIT
nice -n 10 clang -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -c "$root/core/cyclejitter_core.c" -o "$build/core.o"
nice -n 10 clang -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -c "$root/core/cyclejitter_dissect.c" -o "$build/dissect.o"
nice -n 10 clang++ -std=c++17 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer "$root/tests/kernel_test.cpp" "$root/ml/cyclejitter_ml.cpp" "$build/core.o" "$build/dissect.o" -lm -o "$build/kernel_test"
"$build/kernel_test"
