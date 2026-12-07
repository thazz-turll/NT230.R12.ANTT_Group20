#include <windows.h>
#include <fstream>

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved)
{
    switch (ul_reason_for_call)
    {
    case DLL_PROCESS_ATTACH:
    {
        // Tắt cảnh báo thread library để tối ưu
        DisableThreadLibraryCalls(hModule);

        // Ghi file log ra Temp để chứng minh mã đã chạy
        std::ofstream logfile("C:\\Windows\\Temp\\poc_marker.txt", std::ios::app);
        if (logfile.is_open())
        {
            logfile << "[V3] Marker DLL (Basic) executed successfully!\n";
            logfile.close();
        }
        break;
    }
    case DLL_THREAD_ATTACH:
    case DLL_THREAD_DETACH:
    case DLL_PROCESS_DETACH:
        break;
    }
    return TRUE;
}