#pragma once
#include <cstdio>
#include <curl/curl.h>
#include "zipfile.h"

namespace feeds {
struct Sink {
    FILE *file = nullptr;
    size_t received = 0;
};
inline size_t Write(char *buffer, size_t size, size_t count, void *context) {
    Sink &sink = *static_cast<Sink*>(context);
    if (size && count > (MaxBytes - sink.received) / size) return 0;
    size_t written = std::fwrite(buffer, 1, size*count, sink.file);
    sink.received += written;
    return written;
}
inline bool Configure(CURL *curl, const char *url, bool https, Sink &sink) {
    return curl_easy_setopt(curl, CURLOPT_URL, url) == CURLE_OK &&
           curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http,https") == CURLE_OK &&
           curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, https ? "https" : "http,https") == CURLE_OK &&
           curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L) == CURLE_OK &&
           curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L) == CURLE_OK &&
           curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L) == CURLE_OK &&
           curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 8L) == CURLE_OK &&
           curl_easy_setopt(curl, CURLOPT_ACCEPT_ENCODING, "") == CURLE_OK &&
           curl_easy_setopt(curl, CURLOPT_FILETIME, 1L) == CURLE_OK &&
           curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 20L) == CURLE_OK &&
           curl_easy_setopt(curl, CURLOPT_LOW_SPEED_LIMIT, 1L) == CURLE_OK &&
           curl_easy_setopt(curl, CURLOPT_LOW_SPEED_TIME, 60L) == CURLE_OK &&
           curl_easy_setopt(curl, CURLOPT_TIMEOUT, 600L) == CURLE_OK &&
           curl_easy_setopt(curl, CURLOPT_MAXFILESIZE_LARGE, static_cast<curl_off_t>(MaxBytes)) == CURLE_OK &&
           curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, Write) == CURLE_OK &&
           curl_easy_setopt(curl, CURLOPT_WRITEDATA, &sink) == CURLE_OK;
}
}
