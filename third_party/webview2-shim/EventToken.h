// EventToken.h — minimal replacement for the Windows SDK header of the same
// name, needed only when cross-compiling the browser variant for Windows
// with mingw-w64 (which does not ship this header).
//
// The real header ships with the Windows SDK (um/EventToken.h) and defines
// exactly this one struct, used by WebView2.h for COM event registration.
// Layout (a single 64-bit value) matches the SDK definition, so binaries
// built with this shim are ABI-compatible with the real WebView2 runtime.
//
// On a real Windows machine with MSVC + Windows SDK this file is never used.
#pragma once

#ifndef _EVENTTOKEN_H_
#define _EVENTTOKEN_H_

typedef struct EventRegistrationToken {
  __int64 value;
} EventRegistrationToken;

#endif // _EVENTTOKEN_H_
