#include "../src/peerblock/history_store.h"
#include <iostream>
#include <memory>
#define CHECK(x) do { if (!(x)) throw std::runtime_error(#x); } while(0)

int main() {
    using namespace history;
    sqlite3 *db = nullptr;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    std::unique_ptr<sqlite3, decltype(&sqlite3_close)> owner(db, sqlite3_close);
    Exec(db, "create table t_names(id integer primary key, name text);"
        "create table t_origins(id integer primary key);"
        "create table t_history(time real,nameid,source,sourceport,destination,destport,protocol,action,originid);"
        "create index i_actiontime on t_history(action,time);"
        "insert into t_names values(1,'old'),(2,'new');insert into t_origins values(1),(2);"
        "insert into t_history values(julianday('now','-8 days'),1,1,2,3,4,6,1,1),(julianday('now'),2,5,6,7,8,6,1,2)");
    std::string id;
    try {
        Cleanup(db,7,0,true,[&](std::string batch,Query &rows) -> long long {
            id = batch;
            CHECK(rows.read() && rows.text(2) == "old");
            throw std::runtime_error("full disk");
        });
        return 1;
    } catch (const std::runtime_error &e) { CHECK(std::string(e.what()) == "full disk"); }
    CHECK(Number(db,"select count(*) from t_history") == 2);
    Exec(db,"insert into t_history select * from t_history where nameid=1");
    CHECK(Cleanup(db,7,0,true,[&](std::string batch,Query &rows) {
        CHECK(batch == id && rows.read() && rows.text(2)=="old" && !rows.read());
        return 1;
    }));
    CHECK(Number(db,"select count(*) from t_history")==2);
    auto unexpected = [](std::string, Query &)->int { throw std::runtime_error("unexpected archive"); };
    CHECK(Cleanup(db,7,0,false,unexpected));
    CHECK(Number(db,"select count(*) from t_names")==1 && Number(db,"select count(*) from t_origins")==1);
    CHECK(!Cleanup(db,0,0,false,unexpected));
    Clear(db);
    Exec(db,"insert into t_history(time,action) values(julianday('2026-12-31 12:00','utc'),1),"
            "(julianday('2027-01-02 12:00','utc'),1),(julianday('2027-02-04 12:00','utc'),0)");
    std::uint32_t bits[3]{};
    Calendar(db,"2026-12-01",3,bits);
    CHECK(bits[0]==(1u<<30) && bits[1]==2 && !bits[2]);
    CHECK(Cleanup(db,0,1,false,unexpected));
    CHECK(Number(db,"select count(*) from t_history")==0);
    std::cout << "PASS retention, failed archive, restart, size, orphan cleanup and year boundary\n";
}
