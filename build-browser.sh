#!/bin/bash
# 浏览器内置版交叉编译脚本（在 Linux VM 上编 Windows 版）。
# 需要：Go 1.22+、mingw-w64（gcc + g++，x86_64-w64-mingw32- 前缀）。
# webview_go 自带 WebView2 头文件；但 mingw 缺 EventToken.h（Windows SDK 头文件），
# 用 third_party/webview2-shim/ 里的兼容版补上（见该目录说明）。
# WebView2Loader.dll 不参与编译，运行时需要，见 README-Browser.txt。
set -e
cd "$(dirname "$0")"
export GOOS=windows GOARCH=amd64 CGO_ENABLED=1
export CC=x86_64-w64-mingw32-gcc CXX=x86_64-w64-mingw32-g++
export CGO_CXXFLAGS="-I$PWD/third_party/webview2-shim"
go vet ./...
go build -o tunnel-browser.exe ./cmd/browser
file tunnel-browser.exe
ls -lh tunnel-browser.exe
