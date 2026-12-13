#pragma once
#include <windows.h>

// Add the four ALE filters inside the caller's existing WFP transaction.
DWORD AddPeerBlockRules(HANDLE engine);
