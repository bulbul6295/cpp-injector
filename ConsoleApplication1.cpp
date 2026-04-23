#include <windows.h>
#include <iostream>
#include <fstream>
#include <tlhelp32.h>
#include <vector>
#include <string>

struct LoaderData {
    LPVOID ImageBase;
    PIMAGE_NT_HEADERS NtHeaders;
    PIMAGE_BASE_RELOCATION BaseReloc;
    PIMAGE_IMPORT_DESCRIPTOR ImportDesc;
    using tLoadLibraryA = HMODULE(WINAPI*)(LPCSTR);
    using tGetProcAddress = FARPROC(WINAPI*)(HMODULE, LPCSTR);
    tLoadLibraryA fnLoadLibraryA;
    tGetProcAddress fnGetProcAddress;
};


DWORD __stdcall Shellcode(LoaderData* pData) {
    BYTE* pBase = (BYTE*)pData->ImageBase;
    auto* pOptionalHeader = &pData->NtHeaders->OptionalHeader;

    auto delta = (DWORD64)pBase - pOptionalHeader->ImageBase;
    if (delta) {
        auto* pReloc = pData->BaseReloc;
        while (pReloc->VirtualAddress) {
            UINT count = (pReloc->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
            WORD* pRelativeInfo = (WORD*)(pReloc + 1);
            for (UINT i = 0; i < count; ++i) {
                if ((pRelativeInfo[i] >> 12) == IMAGE_REL_BASED_DIR64) {
                    DWORD64* pPatch = (DWORD64*)(pBase + pReloc->VirtualAddress + (pRelativeInfo[i] & 0xFFF));
                    *pPatch += delta;
                }
            }
            pReloc = (IMAGE_BASE_RELOCATION*)((BYTE*)pReloc + pReloc->SizeOfBlock);
        }
    }

    auto* pImportDesc = pData->ImportDesc;
    while (pImportDesc->Name) {
        HMODULE hMod = pData->fnLoadLibraryA((LPCSTR)(pBase + pImportDesc->Name));
        auto* pThunk = (IMAGE_THUNK_DATA*)(pBase + pImportDesc->FirstThunk);
        auto* pOrigThunk = (IMAGE_THUNK_DATA*)(pBase + pImportDesc->OriginalFirstThunk);
        while (pOrigThunk->u1.AddressOfData) {
            if (IMAGE_SNAP_BY_ORDINAL(pOrigThunk->u1.Ordinal)) {
                pThunk->u1.Function = (DWORD64)pData->fnGetProcAddress(hMod, (LPCSTR)(pOrigThunk->u1.Ordinal & 0xFFFF));
            }
            else {
                auto* pImportData = (IMAGE_IMPORT_BY_NAME*)(pBase + pOrigThunk->u1.AddressOfData);
                pThunk->u1.Function = (DWORD64)pData->fnGetProcAddress(hMod, pImportData->Name);
            }
            pThunk++; pOrigThunk++;
        }
        pImportDesc++;
    }

    auto entryPoint = (BOOL(WINAPI*)(HMODULE, DWORD, LPVOID))(pBase + pOptionalHeader->AddressOfEntryPoint);
    return entryPoint((HMODULE)pBase, DLL_PROCESS_ATTACH, NULL);
}
void __stdcall ShellcodeEnd() {}

DWORD GetPid(const char* name) {
    DWORD pid = 0;
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32 pe = { sizeof(pe) };
    if (Process32First(hSnap, &pe)) {
        do { if (!_stricmp(pe.szExeFile, name)) { pid = pe.th32ProcessID; break; } } while (Process32Next(hSnap, &pe));
    }
    CloseHandle(hSnap);
    return pid;
}

int main() {
    const char* dllPath = "G:\\fortnite\\skid sahur\\Dll1\\x64\\Release\\1.dll";
    const char* procName = "RobloxPlayerBeta.exe";

    std::cout << "[*] Looking for Roblox..." << std::endl;
    DWORD pid = GetPid(procName);
    if (!pid) { std::cout << "[-] Roblox not found!" << std::endl; return 1; }

    std::ifstream file(dllPath, std::ios::binary | std::ios::ate);
    auto fileSize = file.tellg();
    std::vector<BYTE> buffer(fileSize);
    file.seekg(0, std::ios::beg);
    file.read((char*)buffer.data(), fileSize);
    file.close();

    HANDLE hProc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    PIMAGE_NT_HEADERS ntHd = (PIMAGE_NT_HEADERS)(buffer.data() + ((PIMAGE_DOS_HEADER)buffer.data())->e_lfanew);

    LPVOID pRemoteImage = VirtualAllocEx(hProc, NULL, ntHd->OptionalHeader.SizeOfImage, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    WriteProcessMemory(hProc, pRemoteImage, buffer.data(), ntHd->OptionalHeader.SizeOfHeaders, NULL);
    auto* pSection = IMAGE_FIRST_SECTION(ntHd);
    for (int i = 0; i < ntHd->FileHeader.NumberOfSections; ++i, ++pSection) {
        WriteProcessMemory(hProc, (LPVOID)((BYTE*)pRemoteImage + pSection->VirtualAddress), (LPVOID)(buffer.data() + pSection->PointerToRawData), pSection->SizeOfRawData, NULL);
    }

    LoaderData data = { pRemoteImage, (PIMAGE_NT_HEADERS)((BYTE*)pRemoteImage + ((PIMAGE_DOS_HEADER)buffer.data())->e_lfanew) };
    data.BaseReloc = (PIMAGE_BASE_RELOCATION)((BYTE*)pRemoteImage + ntHd->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress);
    data.ImportDesc = (PIMAGE_IMPORT_DESCRIPTOR)((BYTE*)pRemoteImage + ntHd->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);
    data.fnLoadLibraryA = LoadLibraryA;
    data.fnGetProcAddress = GetProcAddress;

    LPVOID pDataRem = VirtualAllocEx(hProc, NULL, sizeof(LoaderData), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    WriteProcessMemory(hProc, pDataRem, &data, sizeof(LoaderData), NULL);

    size_t scSize = (BYTE*)ShellcodeEnd - (BYTE*)Shellcode;
    LPVOID pSCRem = VirtualAllocEx(hProc, NULL, scSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    WriteProcessMemory(hProc, pSCRem, Shellcode, scSize, NULL);

    HANDLE hThread = NULL;
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    THREADENTRY32 te = { sizeof(te) };
    if (Thread32First(hSnap, &te)) {
        do {
            if (te.th32OwnerProcessID == pid) {
                hThread = OpenThread(THREAD_ALL_ACCESS, FALSE, te.th32ThreadID);
                break;
            }
        } while (Thread32Next(hSnap, &te));
    }
    CloseHandle(hSnap);

    if (hThread) {
        SuspendThread(hThread);
        CONTEXT ctx = { CONTEXT_CONTROL };
        GetThreadContext(hThread, &ctx);
        ctx.Rip = (DWORD64)pSCRem;
        ctx.Rcx = (DWORD64)pDataRem;
        SetThreadContext(hThread, &ctx);
        ResumeThread(hThread);
        std::cout << "[+] Hijacked Thread " << te.th32ThreadID << ". Injection Complete!" << std::endl;
        CloseHandle(hThread);
    }

    CloseHandle(hProc);
    return 0;
}