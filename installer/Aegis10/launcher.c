/* Aegis 10 | Michael Martinez | Project seal: YS3F-1MJM */
#define UNICODE
#define _UNICODE
#include <windows.h>
#include <wchar.h>

static int fail(const wchar_t *message) {
    MessageBoxW(NULL, message, L"Aegis 10", MB_OK | MB_ICONERROR);
    return 1;
}

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE previous, PWSTR args, int show) {
    wchar_t folder[MAX_PATH];
    wchar_t python[MAX_PATH];
    wchar_t script[MAX_PATH];
    wchar_t command[MAX_PATH * 2 + 32];
    STARTUPINFOW startup = {0};
    PROCESS_INFORMATION process = {0};
    DWORD length = GetModuleFileNameW(NULL, folder, MAX_PATH);
    if (!length || length >= MAX_PATH) {
        return fail(L"Move Aegis 10 to a shorter folder path.");
    }
    wchar_t *separator = wcsrchr(folder, L'\\');
    if (!separator) {
        return fail(L"Could not locate the Aegis 10 folder.");
    }
    *separator = L'\0';
    if (swprintf(python, MAX_PATH, L"%ls\\runtime\\pythonw.exe", folder) < 0 ||
        swprintf(script, MAX_PATH, L"%ls\\aegis.py", folder) < 0) {
        return fail(L"Move Aegis 10 to a shorter folder path.");
    }
    if (GetFileAttributesW(python) == INVALID_FILE_ATTRIBUTES ||
        GetFileAttributesW(script) == INVALID_FILE_ATTRIBUTES) {
        return fail(L"Extract the entire ZIP and keep its files together before launching Aegis 10.");
    }
    swprintf(command, sizeof(command) / sizeof(*command), L"\"%ls\" -E -s \"%ls\"", python, script);
    startup.cb = sizeof(startup);
    if (!CreateProcessW(python, command, NULL, NULL, FALSE, 0, NULL, folder, &startup, &process)) {
        return fail(L"Aegis 10 could not start its bundled runtime.");
    }
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return 0;
}
