#include "../src/peerblock/loadingproc.h"
#include "../src/peerblock/resource.h"
#include <commctrl.h>
#include <iostream>
#include <stdexcept>
#include <thread>

#define CHECK(x) do { if (!(x)) { std::cerr << "Failed at line " << __LINE__ << ": " #x << '\n'; ExitProcess(1); } } while (0)

int wmain(int argc, wchar_t **argv) {
    CHECK(argc == 2);
    auto module = LoadLibraryExW(argv[1], nullptr, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    CHECK(module);
    INITCOMMONCONTROLSEX controls{sizeof(controls), ICC_PROGRESS_CLASS};
    CHECK(InitCommonControlsEx(&controls));
    auto show = [&](LoadingData &data) {
        return DialogBoxParamW(module, MAKEINTRESOURCEW(IDD_LOADING), nullptr, Loading_DlgProc,
                               reinterpret_cast<LPARAM>(&data));
    };
    HANDLE entered = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE finish = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    CHECK(entered && finish);
    LoadingData first, second, failing;
    first.Run = [&](const LoadingProgress &progress) {
        CHECK(progress(0, 1));
        SetEvent(entered);
        CHECK(WaitForSingleObject(finish, 15000) == WAIT_OBJECT_0);
        CHECK(progress(1, 1));
    };
    std::cout << "Opening concurrent list dialogs" << std::endl;
    std::thread otherDialog([&] { CHECK(show(first) == 0 && first.Completed && !first.Error); });
    CHECK(WaitForSingleObject(entered, 10000) == WAIT_OBJECT_0);
    second.Run = [](const LoadingProgress &progress) {
        for (unsigned i = 0; i <= 2500; ++i) CHECK(progress(i,2500));
    };
    std::cout << "First worker ready, starting second dialog" << std::endl;
    CHECK(show(second) == 0 && second.Completed && !second.Error);
    std::cout << "Second dialog completed, checking exception propagation" << std::endl;
    failing.Run = [](const LoadingProgress &) { throw std::runtime_error("invalid list"); };
    CHECK(show(failing) == -1 && failing.Error && !failing.Completed);
    try { std::rethrow_exception(failing.Error); }
    catch (const std::runtime_error &e) { CHECK(std::string(e.what()) == "invalid list"); }
    std::cout << "Releasing first worker" << std::endl;
    SetEvent(finish);
    otherDialog.join();
    CloseHandle(finish);
    CloseHandle(entered);
    FreeLibrary(module);
    std::cout << "PASS independent simultaneous progress dialogs and failed reload reporting\n";
    return 0;
}
