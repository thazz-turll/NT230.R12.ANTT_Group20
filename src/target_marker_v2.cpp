#include <windows.h>
#include <fstream>

// CHÚ Ý CÚ PHÁP CHUYỂN TIẾP:
// Cú pháp này báo cho Linker biết: Nếu có ai gọi hàm "DummyFunction" ở DLL này,
// hãy chuyển tiếp nó sang hàm "DummyFunction" của file "target_real.dll".
// (Thay "DummyFunction" bằng tên hàm thật nếu LoaderApp của bạn có gọi hàm cụ thể).
#pragma comment(linker, "/export:DummyFunction=target_real.DummyFunction")

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved)
{
    if (ul_reason_for_call == DLL_PROCESS_ATTACH)
    {
        // Ghi log đánh dấu
        std::ofstream logfile("C:\\Windows\\Temp\\poc_marker.txt", std::ios::app);
        if (logfile.is_open())
        {
            logfile << "[V2] Proxy DLL loaded. Now loading target_real.dll...\n";
            logfile.close();
        }

        // Chủ động gọi load DLL thật để hiển thị quan hệ Process-Module trong Sysmon Event ID 7
        LoadLibraryA("target_real.dll");
    }
    return TRUE;
}