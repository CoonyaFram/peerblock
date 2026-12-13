#pragma once

#include "rule_index.h"
#include <sqlite3x.hpp>

namespace history {
inline void EnsureOrigins(sqlite3x::sqlite3_connection &db) {
    db.executenonquery("create table if not exists t_origins(id integer primary key autoincrement, details text unique)");
    if (!db.executeint("select count(*) from pragma_table_info('t_history') where name='originid'"))
        db.executenonquery("alter table t_history add column originid integer");
    if (!db.executeint("select count(*) from pragma_table_info('t_history') where name='remoteip'"))
        db.executenonquery("alter table t_history add column remoteip integer");
}

constexpr char AddOrigin[] =
    "insert into t_origins(details) select ?1 where not exists (select 1 from t_origins where details=?1)";
constexpr char AddEvent[] =
    "insert into t_history(time,nameid,source,sourceport,destination,destport,protocol,action,originid,remoteip) "
    "values(julianday(?, 'unixepoch'),?,?,?,?,?,?,?,(select id from t_origins where details=?),?)";
constexpr char PruneOrigins[] =
    "delete from t_origins where id not in (select distinct originid from t_history where originid is not null)";

inline rules::Trace ReadOrigin(sqlite3x::sqlite3_connection &db, long long id, unsigned source, unsigned dest) {
    if (!id) return {};
    sqlite3x::sqlite3_command query(db, "select details from t_origins where id=?");
    query.bind(1, id);
    auto result = query.executereader();
    if (!result.read()) return {};
    return rules::DecodeHits(result.getstring16(0), source, dest);
}
}
