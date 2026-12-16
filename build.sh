#!/bin/bash
set -e
SDK=$(xcrun --sdk iphoneos --show-sdk-path)
MINVER=12.0

echo "[1/3] fishhook.c"
xcrun --sdk iphoneos clang -arch arm64 -miphoneos-version-min=$MINVER -isysroot "$SDK" -O2 -c fishhook.c -o fishhook.o

echo "[2/3] bypass.mm"
xcrun --sdk iphoneos clang++ -arch arm64 -miphoneos-version-min=$MINVER -isysroot "$SDK" -O2 -std=c++17 -fobjc-arc -fobjc-runtime=ios-12.0 -framework Foundation -framework UIKit -framework Security -c bypass.mm -o bypass.o

echo "[3/3] ar"
xcrun ar rcs bypass.a bypass.o fishhook.o
echo ""
echo "built: $(pwd)/bypass.a"
ls -la bypass.a

