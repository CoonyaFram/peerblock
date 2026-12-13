#pragma once
#include <sqlite3.h>
#include <algorithm>
#include <cstdint>
#include <stdexcept>
#include <string>

namespace history {
// The caller holds the connection lock. Never run UI code inside this lock.
inline void Exec(sqlite3 *db, const std::string &sql) {
    if (sqlite3_exec(db, sql.c_str(), nullptr, nullptr, nullptr) != SQLITE_OK)
        throw std::runtime_error(sqlite3_errmsg(db));
}
class Query {
    sqlite3 *db;
    sqlite3_stmt *stmt = nullptr;
public:
    Query(sqlite3 *connection, const std::string &sql) : db(connection) {
        if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK)
            throw std::runtime_error(sqlite3_errmsg(db));
    }
    ~Query() { sqlite3_finalize(stmt); }
    Query(const Query &) = delete;
    Query &operator=(const Query &) = delete;
    bool read() {
        int rc = sqlite3_step(stmt);
        if (rc == SQLITE_ROW) return true;
        if (rc == SQLITE_DONE) return false;
        throw std::runtime_error(sqlite3_errmsg(db));
    }
    long long number(int column = 0) const { return sqlite3_column_int64(stmt, column); }
    std::string text(int column) const {
        const auto *v = sqlite3_column_text(stmt, column);
        if (!v) throw std::runtime_error("Missing history value");
        return std::string(reinterpret_cast<const char*>(v), sqlite3_column_bytes(stmt, column));
    }
};
inline long long Number(sqlite3 *db, const std::string &sql) {
    Query q(db, sql);
    if (!q.read()) throw std::runtime_error("No result from history database");
    return q.number();
}
struct Transaction {
    explicit Transaction(sqlite3 *db) : db(db) { Exec(db, "begin immediate"); }
    ~Transaction() { if (db) sqlite3_exec(db, "rollback", nullptr, nullptr, nullptr); }
    void commit() { Exec(db, "commit"); db = nullptr; }
    Transaction(const Transaction &) = delete;
    Transaction &operator=(const Transaction &) = delete;
    sqlite3 *db;
};
inline void Clear(sqlite3 *db) {
    Transaction tx(db);
    Exec(db, "delete from t_history;delete from t_names;delete from t_origins;drop table if exists t_cleanup");
    tx.commit();
}
inline void Compact(sqlite3 *db, std::uint64_t available) {
    const auto pages = Number(db, "pragma page_count");
    const auto unused = Number(db, "pragma freelist_count");
    if (unused >= 128 && unused * 4 >= pages &&
        available > 2ULL * pages * Number(db, "pragma page_size")) Exec(db, "vacuum");
}

// Persist one high-water mark before publishing archives. Retry uses the same
// file names, same rows and same deadline even after a failed commit or restart.
template<class Publish>
bool Cleanup(sqlite3 *db, int days, long long budget, bool archive, Publish publish) {
    if (days < 0 || days > 9999 || budget < 0) throw std::invalid_argument("Invalid retention limit");
    Exec(db, "create table if not exists t_cleanup(batch text primary key, lastid integer, cutoff real, through integer, archive integer)");
    if (!Number(db, "select count(*) from t_cleanup")) {
        long long count = Number(db, "select count(*) from t_history");
        long long through = 0;
        if (count && budget) {
            const auto used = (Number(db,"pragma page_count") - Number(db,"pragma freelist_count")) * Number(db,"pragma page_size");
            if (used > budget) {
                // Keep about 90% of the budget and remeasure after another batch.
                const long long keep = static_cast<long long>(count * (0.90 * budget / used));
                through = Number(db, "select rowid from t_history order by rowid desc limit 1 offset " + std::to_string(keep));
            }
        }
        if (!days && !through) return false;
        const std::string cutoff = days ? "julianday('now','-" + std::to_string(days) + " days')" : "null";
        Exec(db, "insert into t_cleanup select hex(randomblob(16)),ifnull(max(rowid),0)," + cutoff + "," +
            std::to_string(through) + (archive ? ",1" : ",0") + " from t_history");
    }
    const std::string where =
        " where rowid <= (select lastid from t_cleanup) and (time <= (select cutoff from t_cleanup)"
        " or rowid <= (select through from t_cleanup))";
    Transaction tx(db);
    const auto expected = Number(db, "select count(*) from t_history" + where);
    if (expected && Number(db,"select archive from t_cleanup")) {
        Query job(db, "select batch from t_cleanup");
        job.read();
        const auto batch = job.text(0);
        Query rows(db, "select date(time,'localtime'),time(time,'localtime'),"
            "(select name from t_names where id=nameid),source,sourceport,destination,destport,protocol,action"
            " from t_history" + where + " order by time,rowid");
        if (publish(batch, rows) != expected) throw std::runtime_error("Incomplete history archive");
    }
    if (expected) Exec(db, "delete from t_history" + where);
    if (expected || days) {
        Exec(db, "delete from t_origins where id not in (select originid from t_history where originid is not null)");
        Exec(db, "delete from t_names where id not in (select nameid from t_history where nameid is not null)");
    }
    Exec(db, "delete from t_cleanup");
    tx.commit();
    return expected != 0;
}

// One short index seek per local date. Calendar months can straddle a year.
inline void Calendar(sqlite3 *db, const std::string &first, int months, std::uint32_t *bits) {
    Query days(db, "with recursive dates(d) as (select date('" + first +
        "') union all select date(d,'+1 day') from dates where date(d,'+1 day') < date('" +
        first + "','+" + std::to_string(months) + " months')) "
        "select (strftime('%Y',d)-strftime('%Y','" + first + "'))*12+strftime('%m',d)-strftime('%m','" +
        first + "'),strftime('%d',d)-1 from dates where exists (select 1 from t_history "
        "where action=1 and time>=julianday(d,'utc') and time<julianday(d,'+1 day','utc'))");
    while (days.read()) {
        const auto month = days.number(), day = days.number(1);
        if (month >= 0 && month < months && day >= 0 && day < 31) bits[month] |= 1u << day;
    }
}
}
