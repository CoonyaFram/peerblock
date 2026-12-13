#define NOMINMAX
#include <windows.h>
#include "../src/peerblock/history_origins.h"
#include <iostream>
#include <stdexcept>

using namespace rules;
using namespace sqlite3x;
#define CHECK(x) do { if (!(x)) throw std::runtime_error("Failed at line " + std::to_string(__LINE__) + ": " #x); } while (0)

struct TempDatabase {
    wchar_t file[MAX_PATH]{};
    TempDatabase() {
        wchar_t directory[MAX_PATH]{};
        DWORD length = GetTempPathW(MAX_PATH, directory);
        CHECK(length && length < MAX_PATH && GetTempFileNameW(directory, L"pbh", 0, file));
    }
    ~TempDatabase() { DeleteFileW(file); }
};

static void Store(sqlite3_connection &db, const Trace &trace) {
    sqlite3_command origin(db, history::AddOrigin), event(db, history::AddEvent);
    const auto details = EncodeHits(trace);
    origin.bind(1, details);
    origin.executenonquery();
    event.bind(1, 2300000000LL);
    event.bind(2, 1);
    event.bind(3, static_cast<int>(trace.direction == Inbound ? trace.ip : 1u));
    event.bind(4, 80);
    event.bind(5, static_cast<int>(trace.direction == Outbound ? trace.ip : 1u));
    event.bind(6, 443);
    event.bind(7, 6);
    event.bind(8, 1);
    event.bind(9, details);
    event.bind(10, static_cast<long long>(trace.ip));
    event.executenonquery();
}

static void TestDatabase() {
    TempDatabase file;
    sqlite3_connection db(file.file);
    db.executenonquery("create table t_history(time real,nameid integer,source integer,sourceport integer,"
                       "destination integer,destport integer,protocol integer,action integer)");
    db.executenonquery("insert into t_history(action) values(1)");
    history::EnsureOrigins(db);
    CHECK(db.executeint("select count(*) from t_history where originid is null") == 1);
    const unsigned ip = 0xcb007109;
    Trace incoming{ip, Inbound, {{L"first",L"\u53d7\u4fe1",L"network", {ip-9,ip+6}, Both},
                                 {L"second",L"scan feed",L"overlap", {ip,ip}, Inbound}}};
    Store(db, incoming);
    Store(db, incoming);
    CHECK(db.executeint64("select max(remoteip) from t_history") == ip);
    CHECK(db.executeint("select count(*) from t_history where remoteip is null") == 1);
    auto id = db.executeint64("select originid from t_history where originid is not null limit 1");
    CHECK(id && db.executeint("select count(*) from t_origins") == 1);
    db.close();
    db.open(file.file);
    history::EnsureOrigins(db);
    CHECK(db.executeint("select count(*) from t_history where originid is not null") == 2);
    CHECK(db.executeint("select count(*) from t_history where originid is null") == 1);
    auto restored = history::ReadOrigin(db, id, ip, 1);
    CHECK(restored.ip == ip && restored.direction == Inbound && restored.hits.size() == 2);
    CHECK(EncodeHits(restored) == EncodeHits(incoming));

    // Remove an old origin, compact the file, then reuse the IP in a later outbound event.
    db.executenonquery("delete from t_history where originid is not null");
    db.executenonquery(history::PruneOrigins);
    db.executenonquery("vacuum");
    Trace outgoing{ip, Outbound, {{L"new",L"New feed",L"new name", {ip,ip}, Outbound}}};
    Store(db, outgoing);
    CHECK(history::ReadOrigin(db, id, ip, 1).hits.empty());
    CHECK(history::ReadOrigin(db, 0, ip, 1).hits.empty());
    auto newId = db.executeint64("select max(originid) from t_history");
    CHECK(newId != id);
    restored = history::ReadOrigin(db, newId, 1, ip);
    CHECK(restored.ip == ip && restored.hits.size() == 1 && restored.hits.front().source == L"New feed");
}

int main() {
    try { TestDatabase(); }
    catch (const std::exception &e) { std::cerr << e.what() << '\n'; return 1; }
    std::cout << "PASS historic origins, Unicode, migration and cleanup\n";
}
