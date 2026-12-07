/*
 * fluxsbx-win.c - Zero-host-mutation Win32 OS sandbox helper for FluxAgent.
 *
 * Zero external dependencies. Compiles cleanly with:
 *   MSVC:  cl /O2 /W4 /Fe:fluxsbx-win.exe fluxsbx-win.c advapi32.lib userenv.lib kernel32.lib
 *   MinGW: x86_64-w64-mingw32-gcc -O2 -Wall -Wextra -o fluxsbx-win.exe fluxsbx-win.c -ladvapi32 -luserenv -lkernel32
 *
 * Modes:
 *   --probe
 *     Probes Win32 Job Object, Restricted Token, and AppContainer support and prints JSON:
 *     {"jobObject":true,"restrictedToken":true,"appContainer":true}
 *
 *   --mode restricted [--cwd <dir>] [--max-procs <N>] [--max-mem-mb <N>] -- <cmd> [args...]
 *     Zero host mutation, crash-safe: creates a Win32 Job Object (KILL_ON_JOB_CLOSE,
 *     ACTIVE_PROCESS cap, JOB_MEMORY cap, UILIMIT_ALL) and spawns child suspended with
 *     CreateRestrictedToken(DISABLE_MAX_PRIVILEGE | LUA_TOKEN), assigns to Job, resumes.
 *
 *   --mode appcontainer [--allow-rw <path>]... [--allow-ro <path>]...
 *          [--deny-net] [--allow-local-net] [--cwd <dir>] [--max-procs <N>] [--max-mem-mb <N>]
 *          -- <cmd> [args...]
 *     Full kernel filesystem + network isolation without mutating the host user's SID:
 *     creates an ephemeral per-run AppContainer profile, grants ONLY the ephemeral
 *     AppContainer SID access to allowlisted roots (never denying the host user), spawns
 *     with PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES + Job Object limits, and revokes
 *     the ephemeral SID + deletes the profile on exit.
 */

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0602
#endif

#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <userenv.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES
#define PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES 0x00020009
#endif
#ifndef EXTENDED_STARTUPINFO_PRESENT
#define EXTENDED_STARTUPINFO_PRESENT 0x00080000
#endif
#ifndef DISABLE_MAX_PRIVILEGE
#define DISABLE_MAX_PRIVILEGE 0x1
#endif
#ifndef LUA_TOKEN
#define LUA_TOKEN 0x4
#endif
#ifndef JOB_OBJECT_UILIMIT_ALL
#define JOB_OBJECT_UILIMIT_ALL 0x000000FF
#endif

#define MAX_GRANT_PATHS 64
#define DEFAULT_MAX_PROCS 256
#define DEFAULT_MAX_MEM_MB 4096

typedef HRESULT (WINAPI *PFN_CreateAppContainerProfile)(
    PCWSTR pszAppContainerName,
    PCWSTR pszDisplayName,
    PCWSTR pszDescription,
    PSID_AND_ATTRIBUTES pCapabilities,
    DWORD dwCapabilityCount,
    PSID *ppSidAppContainerSid);

typedef HRESULT (WINAPI *PFN_DeleteAppContainerProfile)(PCWSTR pszAppContainerName);

typedef struct {
    wchar_t *path;
    DWORD access_mask;
    BOOL granted;
} GrantEntry;

static volatile HANDLE g_active_job = NULL;

static BOOL WINAPI sandbox_ctrl_handler(DWORD ctrl_type) {
    if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT || ctrl_type == CTRL_CLOSE_EVENT) {
        HANDLE h = g_active_job;
        if (h) {
            TerminateJobObject(h, 130);
        }
        return TRUE; /* Let WaitForSingleObject unblock so normal AppContainer/ACE cleanup runs */
    }
    return FALSE;
}

/* Minimal dependency-free Win32 command-line parser (avoids shell32.lib). */
static wchar_t **parse_win32_cmdline(const wchar_t *cmd, int *out_argc) {
    int cap = 16, argc = 0;
    wchar_t **argv = (wchar_t **)calloc((size_t)cap, sizeof(wchar_t *));
    if (!argv) return NULL;
    const wchar_t *p = cmd;
    while (*p) {
        while (*p == L' ' || *p == L'\t') p++;
        if (!*p) break;
        size_t len = wcslen(p) + 1;
        wchar_t *arg = (wchar_t *)malloc(len * sizeof(wchar_t));
        if (!arg) break;
        size_t out = 0;
        BOOL in_quotes = FALSE;
        while (*p && (in_quotes || (*p != L' ' && *p != L'\t'))) {
            if (*p == L'\\') {
                size_t bs = 0;
                while (*p == L'\\') { bs++; p++; }
                if (*p == L'"') {
                    for (size_t i = 0; i < bs / 2; i++) arg[out++] = L'\\';
                    if (bs % 2 == 1) { arg[out++] = L'"'; p++; }
                    else { in_quotes = !in_quotes; p++; }
                } else {
                    for (size_t i = 0; i < bs; i++) arg[out++] = L'\\';
                }
            } else if (*p == L'"') {
                in_quotes = !in_quotes;
                p++;
            } else {
                arg[out++] = *p++;
            }
        }
        arg[out] = L'\0';
        if (argc >= cap) {
            cap *= 2;
            wchar_t **next = (wchar_t **)realloc(argv, (size_t)cap * sizeof(wchar_t *));
            if (!next) { free(arg); break; }
            argv = next;
        }
        argv[argc++] = arg;
    }
    *out_argc = argc;
    return argv;
}

static wchar_t *build_quoted_cmdline(int argc, wchar_t **argv) {
    size_t total = 1;
    for (int i = 0; i < argc; i++) total += wcslen(argv[i]) * 2 + 4;
    wchar_t *buf = (wchar_t *)calloc(total, sizeof(wchar_t));
    if (!buf) return NULL;
    size_t pos = 0;
    for (int i = 0; i < argc; i++) {
        if (i > 0) buf[pos++] = L' ';
        const wchar_t *s = argv[i];
        BOOL need_quotes = (*s == L'\0' || wcspbrk(s, L" \t\n\v\"") != NULL);
        if (!need_quotes) {
            size_t n = wcslen(s);
            wmemcpy(buf + pos, s, n);
            pos += n;
            continue;
        }
        buf[pos++] = L'"';
        while (*s) {
            size_t bs = 0;
            while (*s == L'\\') { bs++; s++; }
            if (*s == L'\0') {
                for (size_t k = 0; k < bs * 2; k++) buf[pos++] = L'\\';
                break;
            } else if (*s == L'"') {
                for (size_t k = 0; k < bs * 2 + 1; k++) buf[pos++] = L'\\';
                buf[pos++] = L'"';
                s++;
            } else {
                for (size_t k = 0; k < bs; k++) buf[pos++] = L'\\';
                buf[pos++] = *s++;
            }
        }
        buf[pos++] = L'"';
    }
    buf[pos] = L'\0';
    return buf;
}

static HANDLE create_sandbox_job(DWORD max_procs, SIZE_T max_mem_mb) {
    HANDLE hJob = CreateJobObjectW(NULL, NULL);
    if (!hJob) return NULL;

    JOBOBJECT_EXTENDED_LIMIT_INFORMATION ext;
    ZeroMemory(&ext, sizeof(ext));
    ext.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
        JOB_OBJECT_LIMIT_JOB_MEMORY |
        JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    ext.BasicLimitInformation.ActiveProcessLimit = max_procs > 0 ? max_procs : DEFAULT_MAX_PROCS;
    ext.JobMemoryLimit = (max_mem_mb > 0 ? max_mem_mb : DEFAULT_MAX_MEM_MB) * (SIZE_T)1024 * (SIZE_T)1024;
    if (!SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, &ext, sizeof(ext))) {
        CloseHandle(hJob);
        return NULL;
    }

    JOBOBJECT_BASIC_UI_RESTRICTIONS ui;
    ZeroMemory(&ui, sizeof(ui));
    ui.UIRestrictionsClass = JOB_OBJECT_UILIMIT_ALL;
    SetInformationJobObject(hJob, JobObjectBasicUIRestrictions, &ui, sizeof(ui));
    return hJob;
}

static BOOL load_userenv_appcontainer(
    HMODULE *out_mod,
    PFN_CreateAppContainerProfile *out_create,
    PFN_DeleteAppContainerProfile *out_delete) {
    HMODULE mod = LoadLibraryW(L"userenv.dll");
    if (!mod) return FALSE;
    *out_create = (PFN_CreateAppContainerProfile)(void *)GetProcAddress(mod, "CreateAppContainerProfile");
    *out_delete = (PFN_DeleteAppContainerProfile)(void *)GetProcAddress(mod, "DeleteAppContainerProfile");
    if (!*out_create || !*out_delete) {
        FreeLibrary(mod);
        return FALSE;
    }
    *out_mod = mod;
    return TRUE;
}

/* Grants or revokes ONLY the ephemeral AppContainer SID without recursive DACL propagation
 * (never uses SUB_CONTAINERS_AND_OBJECTS_INHERIT, which stalls on node_modules and mutates repo file ACEs). */
static BOOL update_ephemeral_sid_acl(const wchar_t *path, PSID ac_sid, DWORD access_mask, BOOL revoke) {
    PACL old_dacl = NULL, new_dacl = NULL;
    PSECURITY_DESCRIPTOR sd = NULL;
    DWORD rc = GetNamedSecurityInfoW(
        (LPWSTR)path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
        NULL, NULL, &old_dacl, NULL, &sd);
    if (rc != ERROR_SUCCESS) return FALSE;

    EXPLICIT_ACCESSW ea;
    ZeroMemory(&ea, sizeof(ea));
    ea.grfAccessPermissions = access_mask;
    ea.grfAccessMode = revoke ? REVOKE_ACCESS : GRANT_ACCESS;
    ea.grfInheritance = NO_INHERITANCE;
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea.Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
    ea.Trustee.ptstrName = (LPWSTR)ac_sid;

    rc = SetEntriesInAclW(1, &ea, old_dacl, &new_dacl);
    if (rc == ERROR_SUCCESS) {
        rc = SetNamedSecurityInfoW(
            (LPWSTR)path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
            NULL, NULL, new_dacl, NULL);
    }
    if (new_dacl) LocalFree(new_dacl);
    if (sd) LocalFree(sd);
    return rc == ERROR_SUCCESS;
}

static int run_probe(void) {
    BOOL job_ok = FALSE, restricted_ok = FALSE, ac_ok = FALSE;

    HANDLE hJob = create_sandbox_job(DEFAULT_MAX_PROCS, DEFAULT_MAX_MEM_MB);
    if (hJob) { job_ok = TRUE; CloseHandle(hJob); }

    HANDLE hToken = NULL, hRestricted = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY, &hToken)) {
        if (CreateRestrictedToken(hToken, DISABLE_MAX_PRIVILEGE | LUA_TOKEN, 0, NULL, 0, NULL, 0, NULL, &hRestricted)) {
            restricted_ok = TRUE;
            CloseHandle(hRestricted);
        }
        CloseHandle(hToken);
    }

    HMODULE userenv = NULL;
    PFN_CreateAppContainerProfile fn_create = NULL;
    PFN_DeleteAppContainerProfile fn_delete = NULL;
    if (load_userenv_appcontainer(&userenv, &fn_create, &fn_delete)) {
        wchar_t name[96];
        swprintf(name, 96, L"FluxAgent.Probe.%lu.%llu",
            (unsigned long)GetCurrentProcessId(), (unsigned long long)GetTickCount64());
        PSID sid = NULL;
        HRESULT hr = fn_create(name, L"FluxAgent Probe", L"Capability probe", NULL, 0, &sid);
        if (SUCCEEDED(hr) && sid) {
            ac_ok = TRUE;
            FreeSid(sid);
            fn_delete(name);
        }
        FreeLibrary(userenv);
    }

    printf("{\"jobObject\":%s,\"restrictedToken\":%s,\"appContainer\":%s}\n",
        job_ok ? "true" : "false",
        restricted_ok ? "true" : "false",
        ac_ok ? "true" : "false");
    return 0;
}

static int run_restricted_mode(
    wchar_t *cmdline, const wchar_t *cwd, DWORD max_procs, SIZE_T max_mem_mb) {
    HANDLE hJob = create_sandbox_job(max_procs, max_mem_mb);
    if (!hJob) {
        fwprintf(stderr, L"fluxsbx-win: CreateJobObjectW failed (%lu)\n", (unsigned long)GetLastError());
        return 126;
    }

    HANDLE hToken = NULL, hRestricted = NULL;
    if (!OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID,
            &hToken) ||
        !CreateRestrictedToken(
            hToken, DISABLE_MAX_PRIVILEGE | LUA_TOKEN, 0, NULL, 0, NULL, 0, NULL, &hRestricted)) {
        fwprintf(stderr, L"fluxsbx-win: CreateRestrictedToken failed (%lu)\n", (unsigned long)GetLastError());
        if (hToken) CloseHandle(hToken);
        CloseHandle(hJob);
        return 126;
    }
    CloseHandle(hToken);

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    ZeroMemory(&pi, sizeof(pi));
    si.cb = sizeof(si);

    DWORD flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT;
    if (!CreateProcessAsUserW(hRestricted, NULL, cmdline, NULL, NULL, TRUE, flags, NULL, cwd, &si, &pi)) {
        fwprintf(stderr, L"fluxsbx-win: CreateProcessAsUserW failed (%lu)\n", (unsigned long)GetLastError());
        CloseHandle(hRestricted);
        CloseHandle(hJob);
        return 126;
    }
    CloseHandle(hRestricted);

    if (!AssignProcessToJobObject(hJob, pi.hProcess)) {
        fwprintf(stderr, L"fluxsbx-win: AssignProcessToJobObject failed (%lu)\n", (unsigned long)GetLastError());
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        CloseHandle(hJob);
        return 126;
    }

    g_active_job = hJob;
    SetConsoleCtrlHandler(sandbox_ctrl_handler, TRUE);
    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);
    WaitForSingleObject(pi.hProcess, INFINITE);
    g_active_job = NULL;
    SetConsoleCtrlHandler(sandbox_ctrl_handler, FALSE);

    DWORD exit_code = 1;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hProcess);
    CloseHandle(hJob);
    return (int)exit_code;
}

static int run_appcontainer_mode(
    wchar_t *cmdline, const wchar_t *cwd,
    GrantEntry *grants, int grant_count,
    BOOL deny_net, BOOL allow_local_net,
    DWORD max_procs, SIZE_T max_mem_mb) {
    HMODULE userenv = NULL;
    PFN_CreateAppContainerProfile fn_create = NULL;
    PFN_DeleteAppContainerProfile fn_delete = NULL;
    if (!load_userenv_appcontainer(&userenv, &fn_create, &fn_delete)) {
        fwprintf(stderr, L"fluxsbx-win: AppContainer API unavailable on this Windows host\n");
        return 126;
    }

    HANDLE hJob = create_sandbox_job(max_procs, max_mem_mb);
    if (!hJob) {
        fwprintf(stderr, L"fluxsbx-win: CreateJobObjectW failed (%lu)\n", (unsigned long)GetLastError());
        FreeLibrary(userenv);
        return 126;
    }

    SID_AND_ATTRIBUTES caps[2];
    DWORD cap_count = 0;
    ZeroMemory(caps, sizeof(caps));
    if (!deny_net) {
        PSID inet_sid = NULL;
        if (ConvertStringSidToSidW(L"S-1-15-3-1", &inet_sid)) {
            caps[cap_count].Sid = inet_sid;
            caps[cap_count].Attributes = SE_GROUP_ENABLED;
            cap_count++;
        }
    }
    if (!deny_net || allow_local_net) {
        PSID local_sid = NULL;
        if (ConvertStringSidToSidW(L"S-1-15-3-3", &local_sid)) {
            caps[cap_count].Sid = local_sid;
            caps[cap_count].Attributes = SE_GROUP_ENABLED;
            cap_count++;
        }
    }

    wchar_t profile_name[96];
    swprintf(profile_name, 96, L"FluxAgent.Sbx.%lu.%llu",
        (unsigned long)GetCurrentProcessId(), (unsigned long long)GetTickCount64());

    PSID ac_sid = NULL;
    HRESULT hr = fn_create(
        profile_name, L"FluxAgent Sandbox", L"Ephemeral FluxAgent AppContainer",
        cap_count > 0 ? caps : NULL, cap_count, &ac_sid);
    if (FAILED(hr) || !ac_sid) {
        fwprintf(stderr, L"fluxsbx-win: CreateAppContainerProfile failed (0x%08lx)\n", (unsigned long)hr);
        for (DWORD i = 0; i < cap_count; i++) LocalFree(caps[i].Sid);
        CloseHandle(hJob);
        FreeLibrary(userenv);
        return 126;
    }

    /* Grant ONLY the ephemeral AppContainer SID; host user SID is never touched. */
    for (int i = 0; i < grant_count; i++) {
        grants[i].granted = update_ephemeral_sid_acl(grants[i].path, ac_sid, grants[i].access_mask, FALSE);
    }

    SIZE_T attr_size = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &attr_size);
    LPPROC_THREAD_ATTRIBUTE_LIST attr_list = (LPPROC_THREAD_ATTRIBUTE_LIST)malloc(attr_size);
    int exit_code = 126;

    if (attr_list && InitializeProcThreadAttributeList(attr_list, 1, 0, &attr_size)) {
        SECURITY_CAPABILITIES sec_caps;
        ZeroMemory(&sec_caps, sizeof(sec_caps));
        sec_caps.AppContainerSid = ac_sid;
        sec_caps.Capabilities = cap_count > 0 ? caps : NULL;
        sec_caps.CapabilityCount = cap_count;

        if (UpdateProcThreadAttribute(
                attr_list, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                &sec_caps, sizeof(sec_caps), NULL, NULL)) {
            STARTUPINFOEXW siex;
            PROCESS_INFORMATION pi;
            ZeroMemory(&siex, sizeof(siex));
            ZeroMemory(&pi, sizeof(pi));
            siex.StartupInfo.cb = sizeof(siex);
            siex.lpAttributeList = attr_list;

            DWORD flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT;
            if (CreateProcessW(NULL, cmdline, NULL, NULL, TRUE, flags, NULL, cwd, &siex.StartupInfo, &pi)) {
                if (AssignProcessToJobObject(hJob, pi.hProcess)) {
                    g_active_job = hJob;
                    SetConsoleCtrlHandler(sandbox_ctrl_handler, TRUE);
                    ResumeThread(pi.hThread);
                    CloseHandle(pi.hThread);
                    WaitForSingleObject(pi.hProcess, INFINITE);
                    g_active_job = NULL;
                    SetConsoleCtrlHandler(sandbox_ctrl_handler, FALSE);
                    DWORD rc = 1;
                    GetExitCodeProcess(pi.hProcess, &rc);
                    exit_code = (int)rc;
                } else {
                    fwprintf(stderr, L"fluxsbx-win: AssignProcessToJobObject failed (%lu)\n", (unsigned long)GetLastError());
                    TerminateProcess(pi.hProcess, 1);
                    CloseHandle(pi.hThread);
                }
                CloseHandle(pi.hProcess);
            } else {
                fwprintf(stderr, L"fluxsbx-win: CreateProcessW (AppContainer) failed (%lu)\n", (unsigned long)GetLastError());
            }
        }
        DeleteProcThreadAttributeList(attr_list);
    }
    free(attr_list);

    /* Close Job first so every descendant terminates before revoking ephemeral ACEs. */
    CloseHandle(hJob);
    for (int i = 0; i < grant_count; i++) {
        if (grants[i].granted) {
            update_ephemeral_sid_acl(grants[i].path, ac_sid, grants[i].access_mask, TRUE);
        }
    }
    fn_delete(profile_name);
    FreeSid(ac_sid);
    for (DWORD i = 0; i < cap_count; i++) LocalFree(caps[i].Sid);
    FreeLibrary(userenv);
    return exit_code;
}

int main(void) {
    int argc = 0;
    wchar_t **argv = parse_win32_cmdline(GetCommandLineW(), &argc);
    if (!argv || argc < 2) {
        fwprintf(stderr, L"Usage: fluxsbx-win --probe | --mode <appcontainer|restricted> [options] -- <cmd> [args...]\n");
        return 2;
    }

    const wchar_t *mode = L"restricted";
    const wchar_t *cwd = NULL;
    BOOL deny_net = FALSE;
    BOOL allow_local_net = FALSE;
    DWORD max_procs = DEFAULT_MAX_PROCS;
    SIZE_T max_mem_mb = DEFAULT_MAX_MEM_MB;
    GrantEntry grants[MAX_GRANT_PATHS];
    int grant_count = 0;
    int cmd_index = -1;

    for (int i = 1; i < argc; i++) {
        if (wcscmp(argv[i], L"--probe") == 0) {
            int rc = run_probe();
            for (int k = 0; k < argc; k++) free(argv[k]);
            free(argv);
            return rc;
        } else if (wcscmp(argv[i], L"--") == 0) {
            cmd_index = i + 1;
            break;
        } else if (wcscmp(argv[i], L"--mode") == 0 && i + 1 < argc) {
            mode = argv[++i];
        } else if (wcscmp(argv[i], L"--cwd") == 0 && i + 1 < argc) {
            cwd = argv[++i];
        } else if (wcscmp(argv[i], L"--allow-rw") == 0 && i + 1 < argc) {
            if (grant_count >= MAX_GRANT_PATHS) {
                fwprintf(stderr, L"fluxsbx-win: too many grant paths (max %d)\n", MAX_GRANT_PATHS);
                for (int k = 0; k < argc; k++) free(argv[k]);
                free(argv);
                return 2;
            }
            grants[grant_count].path = argv[++i];
            grants[grant_count].access_mask = GENERIC_ALL;
            grants[grant_count].granted = FALSE;
            grant_count++;
        } else if (wcscmp(argv[i], L"--allow-ro") == 0 && i + 1 < argc) {
            if (grant_count >= MAX_GRANT_PATHS) {
                fwprintf(stderr, L"fluxsbx-win: too many grant paths (max %d)\n", MAX_GRANT_PATHS);
                for (int k = 0; k < argc; k++) free(argv[k]);
                free(argv);
                return 2;
            }
            grants[grant_count].path = argv[++i];
            grants[grant_count].access_mask = GENERIC_READ | GENERIC_EXECUTE;
            grants[grant_count].granted = FALSE;
            grant_count++;
        } else if (wcscmp(argv[i], L"--deny-net") == 0) {
            deny_net = TRUE;
        } else if (wcscmp(argv[i], L"--allow-local-net") == 0) {
            allow_local_net = TRUE;
        } else if (wcscmp(argv[i], L"--max-procs") == 0 && i + 1 < argc) {
            unsigned long v = wcstoul(argv[++i], NULL, 10);
            if (v == 0) {
                fwprintf(stderr, L"fluxsbx-win: invalid --max-procs value\n");
                for (int k = 0; k < argc; k++) free(argv[k]);
                free(argv);
                return 2;
            }
            max_procs = (DWORD)v;
        } else if (wcscmp(argv[i], L"--max-mem-mb") == 0 && i + 1 < argc) {
            unsigned long long v = wcstoull(argv[++i], NULL, 10);
            if (v == 0) {
                fwprintf(stderr, L"fluxsbx-win: invalid --max-mem-mb value\n");
                for (int k = 0; k < argc; k++) free(argv[k]);
                free(argv);
                return 2;
            }
            max_mem_mb = (SIZE_T)v;
        } else {
            fwprintf(stderr, L"fluxsbx-win: unknown or incomplete option '%ls'\n", argv[i]);
            for (int k = 0; k < argc; k++) free(argv[k]);
            free(argv);
            return 2;
        }
    }

    if (cmd_index < 0 || cmd_index >= argc) {
        fwprintf(stderr, L"fluxsbx-win: missing target command after '--'\n");
        for (int k = 0; k < argc; k++) free(argv[k]);
        free(argv);
        return 2;
    }

    wchar_t *cmdline = build_quoted_cmdline(argc - cmd_index, argv + cmd_index);
    if (!cmdline) {
        for (int k = 0; k < argc; k++) free(argv[k]);
        free(argv);
        return 126;
    }

    int rc = 126;
    if (wcscmp(mode, L"restricted") == 0) {
        rc = run_restricted_mode(cmdline, cwd, max_procs, max_mem_mb);
    } else if (wcscmp(mode, L"appcontainer") == 0) {
        rc = run_appcontainer_mode(
            cmdline, cwd, grants, grant_count, deny_net, allow_local_net, max_procs, max_mem_mb);
    } else {
        fwprintf(stderr, L"fluxsbx-win: unknown mode '%ls'\n", mode);
        rc = 2;
    }

    free(cmdline);
    for (int k = 0; k < argc; k++) free(argv[k]);
    free(argv);
    return rc;
}
