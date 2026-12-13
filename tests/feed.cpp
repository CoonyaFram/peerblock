#include "../src/peerblock/feed_download.h"
#include <iostream>
#include <fstream>
#include <memory>
#include <stdexcept>
#include <cstring>

int main(int argc, char **argv) {
    if (argc < 3 || argc > 4) return 2;
    // The fixture runs in its own working directory. The input may be an arbitrary HTTPS feed.
    try {
#ifdef _WIN32
        const feeds::Path staged = L"incoming.tmp", dest = L"installed.list";
#else
        const feeds::Path staged = "incoming.tmp", dest = "installed.list";
#endif
        if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) return 2;
        std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> easy(curl_easy_init(), &curl_easy_cleanup);
        std::unique_ptr<FILE, decltype(&fclose)> out(std::fopen("incoming.tmp", "wb"), &fclose);
        if (!easy || !out) return 2;
        feeds::Sink sink{out.get(), 0};
        std::string url(argv[1]);
        if (!feeds::Configure(easy.get(), url.c_str(), url.compare(0, 8, "https://") == 0, sink)) return 2;
        if (argc == 4) curl_easy_setopt(easy.get(), CURLOPT_CAINFO, argv[3]);
        auto error = curl_easy_perform(easy.get());
        long code = 0;
        curl_easy_getinfo(easy.get(), CURLINFO_RESPONSE_CODE, &code);
        if (std::fclose(out.release()) != 0 || error != CURLE_OK) {
            std::cerr << curl_easy_strerror(error) << "\n"; return 1;
        }
        if (code == 200) {
            if (!feeds::Install(staged, dest, feeds::HttpGzip(easy.get()))) return 1;
        } else if (code != 304) return 1;
        p2p::list list;
        feeds::Read(dest, list);
        std::cout << list.size() << " entries\n";
        return std::string(argv[2]) == "*" || list.size() == std::stoul(argv[2]) ? 0 : 1;
    } catch (const std::exception &e) { std::cerr << e.what() << "\n"; return 1; }
}
