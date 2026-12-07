#include <windows.h>
#include <iostream>

int main() {
    std::cout << "[*] Starting LoaderApp..." << std::endl;
    
    // Lỗ hổng: Không dùng đường dẫn tuyệt đối (VD: "C:\\App\\target.dll")
    HMODULE hMod = LoadLibraryA("target.dll"); 
    
    if (hMod != NULL) {
        std::cout << "[+] Successfully loaded target.dll!" << std::endl;
        // Có thể gọi một hàm export từ DLL ở đây
        FreeLibrary(hMod);
    } else {
        std::cout << "[-] Failed to load DLL. Error: " << GetLastError() << std::endl;
    }
    
    std::cout << "[*] Exiting LoaderApp." << std::endl;
    return 0;
}